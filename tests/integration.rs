use std::{collections::BTreeMap, net::SocketAddr};

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use http_body_util::BodyExt;
use oath::config::{AuthConfig, ProxyAuthConfig, TokenAuthConfig};
use serde_json::{Value, json};
use sha2::Sha256;
use tempfile::TempDir;
use tower::ServiceExt;

use desk::{
    auth::{DeskClaims, ProjectPerm},
    config::{DatabaseConfig, IntegrationsConfig, ServerConfig, StorageConfig, WebhooksConfig},
    db::connect_sqlite,
    server::{build_router, state::AppState},
};

type HmacSha256 = Hmac<Sha256>;

struct TestHarness {
    tmp: TempDir,
    pool: sqlx::SqlitePool,
    app: axum::Router,
    admin_token: String,
    git_secret: String,
    cast_secret: String,
    rev_secret: String,
}

impl TestHarness {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("desk-test.db");
        let att_dir = tmp.path().join("attachments");
        let hs512_file = tmp.path().join("hs512.key");
        let rev_file = tmp.path().join("rev.key");
        let git_file = tmp.path().join("git.key");
        let cast_file = tmp.path().join("cast.key");

        let mut raw = [0u8; 64];
        rand::fill(&mut raw);
        std::fs::write(&hs512_file, URL_SAFE_NO_PAD.encode(raw)).unwrap();
        let rev_secret = "super-secret-revocation-webhook-key".to_owned();
        let git_secret = "super-secret-git-webhook-key".to_owned();
        let cast_secret = "super-secret-cast-webhook-key".to_owned();
        std::fs::write(&rev_file, &rev_secret).unwrap();
        std::fs::write(&git_file, &git_secret).unwrap();
        std::fs::write(&cast_file, &cast_secret).unwrap();

        let cfg = ServerConfig {
            listen: "127.0.0.1:0".into(),
            public_url: Some("https://desk.example.test".into()),
            allowed_hosts: vec![],
            database: DatabaseConfig {
                url: format!("sqlite://{}?mode=rwc", db_path.display()),
                max_connections: 4,
            },
            storage: StorageConfig {
                local_dir: att_dir,
                max_attachment_bytes: 1024 * 1024,
                s3: None,
            },
            backup: None,
            auth: AuthConfig {
                token: Some(TokenAuthConfig {
                    hs512_secret_file: Some(hs512_file),
                    revocation_webhook_secret_file: Some(rev_file),
                    issuer: Some("https://desk.example.test/".into()),
                    audience: Some("desk".into()),
                    ..Default::default()
                }),
                proxy: Some(ProxyAuthConfig {
                    trusted_proxies: vec!["127.0.0.1/32".into()],
                    trusted_unix_socket: false,
                    proxy_secret_file: None,
                    header: "X-Forwarded-Preferred-Username".into(),
                    groups_header: "X-Forwarded-Groups".into(),
                    admin_group: "desk_admin".into(),
                }),
            },
            tls: None,
            webhooks: WebhooksConfig {
                git_secret_file: Some(git_file),
                cast_secret_file: Some(cast_file),
            },
            integrations: IntegrationsConfig::default(),
        };

        let pool = connect_sqlite(&cfg.database).await.unwrap();
        let state = AppState::from_config(cfg, pool.clone()).await.unwrap();
        let mut projects = BTreeMap::new();
        projects.insert("*".into(), ProjectPerm::full());
        let (admin_token, _) = state
            .mint_token(
                "alice",
                "test-admin",
                true,
                DeskClaims {
                    create_project: true,
                    projects,
                },
                Some(3600),
                None,
            )
            .await
            .unwrap();
        let app = build_router(state);
        Self {
            tmp,
            pool,
            app,
            admin_token,
            git_secret,
            cast_secret,
            rev_secret,
        }
    }

    async fn req(&self, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.req_with_headers(
            method,
            uri,
            &[(
                "authorization",
                format!("Bearer {}", self.admin_token).as_str(),
            )],
            body,
        )
        .await
    }

    async fn req_with_headers(
        &self,
        method: Method,
        uri: &str,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let req_body = if let Some(b) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&b).unwrap())
        } else {
            Body::empty()
        };
        let mut req = builder.body(req_body).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, val)
    }
}

fn sign_hmac(secret: &str, payload: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(payload);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[tokio::test]
async fn full_lifecycle_dql_cycles_milestones_and_webhooks() {
    let h = TestHarness::new().await;

    // Health, readiness, OpenAPI, Halo discovery
    let (st, _) = h.req_with_headers(Method::GET, "/healthz", &[], None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, ready) = h.req_with_headers(Method::GET, "/readyz", &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ready["status"], "ready");
    let (st, disc) = h
        .req_with_headers(Method::GET, "/.well-known/halo-plugin.json", &[], None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(disc["id"], "desk");
    let (st, schema) = h.req(Method::GET, "/api/v1/schema", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(schema["openapi"], "3.1.0");

    // Proxy auth check
    let (st, who) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/auth/whoami",
            &[
                ("x-forwarded-preferred-username", "bob"),
                ("x-forwarded-groups", "desk_member"),
            ],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(who["sub"], "bob");
    assert_eq!(who["auth_method"], "proxy");

    // Create project bound to servworks/desk
    let (st, proj) = h
        .req(
            Method::POST,
            "/api/v1/projects",
            Some(json!({
                "key": "hive",
                "name": "Hive Infra",
                "repo_binding": "servworks/desk"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(proj["key"], "HIVE");

    // Create cycle and milestone
    let (st, cyc1) = h
        .req(
            Method::POST,
            "/api/v1/projects/HIVE/cycles",
            Some(json!({
                "name": "Cycle 1",
                "starts_at": "2026-12-01",
                "ends_at": "2026-12-14",
                "status": "active"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let cyc1_id = cyc1["id"].as_str().unwrap().to_owned();

    let (st, ms) = h
        .req(
            Method::POST,
            "/api/v1/projects/HIVE/milestones",
            Some(json!({
                "name": "v0.1.0",
                "bank_cache": "bresilla",
                "bank_repo": "servworks/desk",
                "bank_version": "v0.1.0"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let ms_id = ms["id"].as_str().unwrap().to_owned();

    // Create epic + child bug with labels and checklist
    let (st, epic) = h
        .req(
            Method::POST,
            "/api/v1/tickets",
            Some(json!({
                "project": "HIVE",
                "title": "Build SQLite Desk platform",
                "kind": "epic",
                "priority": "high",
                "cycle_id": cyc1_id,
                "milestone_id": ms_id
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(epic["key_text"], "HIVE-1");

    let (st, bug) = h
        .req(
            Method::POST,
            "/api/v1/tickets",
            Some(json!({
                "project": "HIVE",
                "title": "Fix memory leak in FTS index",
                "kind": "bug",
                "priority": "urgent",
                "assignee": "alice",
                "parent": "HIVE-1",
                "cycle_id": cyc1_id,
                "milestone_id": ms_id,
                "labels": ["security", "sqlite"],
                "checklist": ["Reproduce crash", "Add regression test"]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(bug["key_text"], "HIVE-2");

    // Cycle detection on blocks link
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/tickets/HIVE-1/links",
            Some(json!({ "target": "HIVE-2", "kind": "blocks" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/tickets/HIVE-2/links",
            Some(json!({ "target": "HIVE-1", "kind": "blocks" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // DQL search + FTS5
    let (st, found) = h
        .req(
            Method::GET,
            "/api/v1/tickets?q=project:HIVE+priority%3E=urgent+label:security+memory",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(found.as_array().unwrap().len(), 1);
    assert_eq!(found[0]["key_text"], "HIVE-2");

    // Move HIVE-2 across workflow states
    let (st, moved) = h
        .req(
            Method::POST,
            "/api/v1/tickets/HIVE-2/move",
            Some(json!({ "state": "in-progress" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(moved["state_slug"], "in-progress");

    // Compact context endpoint
    let (st, ctx) = h
        .req(Method::GET, "/api/v1/tickets/HIVE-2/context", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ctx["git_checkout_cmd"].as_str().unwrap().contains("hive-2"));

    // Inbound signed veco/git webhook closing HIVE-2
    let git_payload = json!({
        "ref": "refs/heads/main",
        "repository": { "full_name": "servworks/desk" },
        "commits": [{
            "id": "deadbeef1234",
            "message": "fix: release FTS handle\n\nFixes HIVE-2",
            "url": "https://veco.bresilla.com/servworks/desk/commit/deadbeef1234"
        }]
    });
    let raw_git = serde_json::to_vec(&git_payload).unwrap();
    let sig = sign_hmac(&h.git_secret, &raw_git);
    let (st, wh_res) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/webhooks/git",
            &[("x-veco-signature-256", &sig), ("x-veco-event", "push")],
            Some(git_payload),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(wh_res["transitioned"][0], "HIVE-2");

    // Verify HIVE-2 transitioned to completed & has dev_link
    let (st, detail) = h.req(Method::GET, "/api/v1/tickets/HIVE-2", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(detail["ticket"]["state_category"], "completed");
    assert_eq!(detail["dev_links"][0]["provider"], "veco");

    // Inbound signed Cast webhook failing main -> attaches CI run & files triage incident
    let cast_payload = json!({
        "event": "run.failed",
        "repo": "servworks/desk",
        "run_id": "991",
        "commit_sha": "deadbeef1234",
        "ref": "refs/heads/main",
        "status": "failed",
        "url": "https://cast.bresilla.com/runs/991"
    });
    let raw_cast = serde_json::to_vec(&cast_payload).unwrap();
    let cast_sig = sign_hmac(&h.cast_secret, &raw_cast);
    let (st, cast_res) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/webhooks/cast",
            &[("x-cast-signature-256", &cast_sig)],
            Some(cast_payload),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cast_res["linked_count"], 1);
    assert_eq!(cast_res["created_incident"], "HIVE-3");

    // Triage queue contains HIVE-3, accept it
    let (st, triage) = h
        .req(Method::GET, "/api/v1/projects/HIVE/triage", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(triage.as_array().unwrap().len(), 1);
    let (st, accepted) = h
        .req(
            Method::POST,
            "/api/v1/tickets/HIVE-3/triage/accept",
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(accepted["state_category"], "unstarted");

    // Rollover Cycle 1 -> completed HIVE-2 stays, unfinished HIVE-1 rolls to backlog
    let (st, roll) = h
        .req(
            Method::POST,
            &format!("/api/v1/projects/HIVE/cycles/{cyc1_id}/rollover"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(roll["completed_count"], 1);
    assert_eq!(roll["moved_tickets"], 1);

    // Milestone changelog includes Bank metadata & HIVE-2
    let (st, cl) = h
        .req(
            Method::GET,
            &format!("/api/v1/projects/HIVE/milestones/{ms_id}/changelog"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let md = cl["markdown"].as_str().unwrap();
    assert!(md.contains("Bank Release"));
    assert!(md.contains("HIVE-2"));

    // Revocation webhook invalidates active token immediately
    let whoami_res = h.req(Method::GET, "/api/v1/auth/whoami", None).await;
    let jti = whoami_res.1["jti"].as_str().unwrap().to_owned();
    let rev_payload = json!({ "jti": jti, "subject": "alice", "revoked": true });
    let raw_rev = serde_json::to_vec(&rev_payload).unwrap();
    let rev_sig = sign_hmac(&h.rev_secret, &raw_rev);
    let (st, _) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/internal/revocations",
            &[("x-oath-signature-256", &rev_sig)],
            Some(rev_payload),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = h.req(Method::GET, "/api/v1/auth/whoami", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn jira_parity_workflows_automation_reports_rbac_sla_import_export() {
    let h = TestHarness::new().await;

    // 1. Create two projects (CORE + OPS)
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects",
            Some(
                json!({ "key": "CORE", "name": "Core Platform", "repo_binding": "servworks/core" }),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects",
            Some(json!({ "key": "OPS", "name": "Operations", "repo_binding": "servworks/ops" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // 2. Define custom field (select) + component with auto-lead + template + automation rule + SLA policy
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects/CORE/fields",
            Some(json!({
                "name": "Environment",
                "field_type": "select",
                "options": ["dev", "staging", "prod"],
                "required": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects/CORE/components",
            Some(json!({
                "name": "storage",
                "lead": "carol",
                "default_assignee_mode": "component_lead"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, tpl) = h
        .req(
            Method::POST,
            "/api/v1/projects/CORE/templates",
            Some(json!({
                "name": "Bug Report",
                "kind": "bug",
                "priority": "high",
                "title_prefix": "[BUG] ",
                "body_md": "Steps to reproduce:",
                "labels": ["triaged"],
                "checklist": ["Confirm repro", "Add test"]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let tpl_id = tpl["id"].as_str().unwrap().to_owned();

    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects/CORE/automations",
            Some(json!({
                "name": "Auto-label urgent bugs",
                "trigger_event": "ticket.created",
                "condition": { "kind": "bug" },
                "action_type": "add_label",
                "action": { "label": "auto-bug" }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects/CORE/sla-policies",
            Some(json!({
                "name": "Bug SLA",
                "match_dql": "kind:bug",
                "first_response_mins": 60,
                "resolution_mins": 240,
                "pause_categories": ["triage", "canceled"]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // 3. Custom field validation rejects missing required field and invalid option
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/tickets",
            Some(json!({ "project": "CORE", "title": "Missing env" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/tickets",
            Some(json!({
                "project": "CORE",
                "title": "Bad env",
                "custom_fields": { "environment": "mars" }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Create ticket using template + component auto-lead + valid custom field + estimate
    let (st, t1) = h
        .req(
            Method::POST,
            "/api/v1/tickets",
            Some(json!({
                "project": "CORE",
                "title": "Crash on empty WAL",
                "template_id": tpl_id,
                "components": ["storage"],
                "original_estimate_minutes": 120,
                "custom_fields": { "environment": "prod" }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(t1["key_text"], "CORE-1");
    assert_eq!(t1["title"], "[BUG] Crash on empty WAL");
    assert_eq!(t1["assignee"], "carol");
    assert!(
        t1["labels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["name"] == "auto-bug")
    );
    assert!(t1["sla_status"].is_object());

    // 5. DQL custom field, component, and watcher queries
    let (st, res) = h
        .req(
            Method::GET,
            "/api/v1/tickets?q=project:CORE+cf.environment:prod+component:storage+watcher:carol",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res.as_array().unwrap().len(), 1);

    // 6. Worklogs decrement remaining_estimate_minutes & comment editing works
    let (st, wl) = h
        .req(
            Method::POST,
            "/api/v1/tickets/CORE-1/worklogs",
            Some(json!({ "minutes": 45, "note": "Investigated WAL header" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let wl_id = wl["id"].as_str().unwrap().to_owned();
    let (st, det) = h.req(Method::GET, "/api/v1/tickets/CORE-1", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(det["ticket"]["remaining_estimate_minutes"], 75);
    assert_eq!(det["logged_minutes_total"], 45);
    let (st, _) = h
        .req(
            Method::PATCH,
            &format!("/api/v1/tickets/CORE-1/worklogs/{wl_id}"),
            Some(json!({ "minutes": 50 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, cm) = h
        .req(
            Method::POST,
            "/api/v1/tickets/CORE-1/comments",
            Some(json!({ "body_md": "Initial note" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let cm_id = cm["id"].as_str().unwrap().to_owned();
    let (st, edited) = h
        .req(
            Method::PATCH,
            &format!("/api/v1/tickets/CORE-1/comments/{cm_id}"),
            Some(json!({ "body_md": "Updated note" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(edited["edited"], 1);

    // 7. Workflow transition enforcement: require resolution when moving to Done
    let (_, pd) = h.req(Method::GET, "/api/v1/projects/CORE", None).await;
    let states = pd["states"].as_array().unwrap();
    let todo_id = states.iter().find(|s| s["slug"] == "todo").unwrap()["id"]
        .as_str()
        .unwrap();
    let inprog_id = states.iter().find(|s| s["slug"] == "in-progress").unwrap()["id"]
        .as_str()
        .unwrap();
    let done_id = states.iter().find(|s| s["slug"] == "done").unwrap()["id"]
        .as_str()
        .unwrap();

    let (st, _) = h
        .req(
            Method::PATCH,
            "/api/v1/projects/CORE",
            Some(json!({ "enforce_transitions": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects/CORE/transitions",
            Some(json!({
                "from_state_id": todo_id,
                "to_state_id": inprog_id,
                "name": "Start Work"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects/CORE/transitions",
            Some(json!({
                "from_state_id": inprog_id,
                "to_state_id": done_id,
                "name": "Resolve",
                "validators": { "require_fields": ["resolution"] }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // Direct Todo -> Done blocked
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/tickets/CORE-1/move",
            Some(json!({ "state": "done" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Todo -> In Progress succeeds
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/tickets/CORE-1/move",
            Some(json!({ "state": "in-progress" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // In Progress -> Done without resolution blocked, with resolution succeeds
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/tickets/CORE-1/move",
            Some(json!({ "state": "done" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, done_t) = h
        .req(
            Method::POST,
            "/api/v1/tickets/CORE-1/move",
            Some(json!({ "state": "done", "resolution": "fixed" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(done_t["resolution"], "fixed");

    // History DQL query finds ticket that was in-progress
    let (st, hist) = h
        .req(
            Method::GET,
            "/api/v1/tickets?q=project:CORE+was-state:in-progress+resolution:fixed",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hist.as_array().unwrap().len(), 1);

    // 8. Clone + Cross-Project Move with permanent old-key redirect alias
    let (st, cloned) = h
        .req(
            Method::POST,
            "/api/v1/tickets/CORE-1/clone",
            Some(json!({ "include_checklist": true })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(cloned["key_text"], "CORE-2");

    let (st, moved_proj) = h
        .req(
            Method::POST,
            "/api/v1/tickets/CORE-2/move-project",
            Some(json!({ "target_project": "OPS" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(moved_proj["key_text"], "OPS-1");

    // Old key CORE-2 still resolves transparently to OPS-1!
    let (st, alias_res) = h.req(Method::GET, "/api/v1/tickets/CORE-2", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(alias_res["ticket"]["key_text"], "OPS-1");

    // 9. Restricted security ACL hides ticket from non-allowlisted proxy users
    let (st, _) = h
        .req(
            Method::PATCH,
            "/api/v1/tickets/OPS-1",
            Some(json!({ "security_level": "restricted", "security_acl": ["dave"] })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/tickets/OPS-1",
            &[("x-forwarded-preferred-username", "eve")],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/tickets/OPS-1",
            &[("x-forwarded-preferred-username", "dave")],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 10. CSV + Jira JSON Import & CSV Export
    let (st, imp_csv) = h
        .req(
            Method::POST,
            "/api/v1/projects/OPS/import",
            Some(json!({
                "format": "csv",
                "payload": "title,kind,priority,labels\nRotate TLS certs,task,high,infra;tls\n"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(imp_csv["imported_count"], 1);

    let (st, imp_jira) = h
        .req(
            Method::POST,
            "/api/v1/projects/OPS/import",
            Some(json!({
                "format": "jira",
                "payload": {
                    "issues": [{
                        "fields": {
                            "summary": "Migrated Jira ticket",
                            "issuetype": { "name": "Defect" },
                            "priority": { "name": "Highest" },
                            "labels": ["migrated"]
                        }
                    }]
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(imp_jira["imported_count"], 1);

    let (st, exp_csv) = h
        .req(Method::GET, "/api/v1/projects/OPS/export?format=csv", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(exp_csv.as_str().unwrap().contains("Migrated Jira ticket"));

    // 11. Agile Reports, Dashboards, & Public Intake Form
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects/CORE/cycles",
            Some(json!({
                "name": "Sprint 1",
                "starts_at": "2026-12-01",
                "ends_at": "2026-12-14",
                "status": "active"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    for rpt in [
        "burndown",
        "burnup",
        "velocity",
        "cfd",
        "cycle-time",
        "created-vs-resolved",
    ] {
        let (st, _) = h
            .req(
                Method::GET,
                &format!("/api/v1/projects/CORE/reports/{rpt}"),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "report {rpt} failed");
    }

    let (st, dash) = h
        .req(Method::GET, "/api/v1/projects/CORE/dashboard", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(dash["by_category"].is_array());

    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects/OPS/intake-forms",
            Some(json!({
                "slug": "ops-help",
                "title": "Ops Support",
                "public_enabled": true,
                "require_auth": false
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, intake_res) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/intake/ops-help",
            &[],
            Some(json!({
                "title": "Need VPN access",
                "reporter_name": "guest-user"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(intake_res["state"], "triage");
}

#[tokio::test]
async fn migration_0001_to_0002_preserves_existing_data() {
    use sqlx::{Executor, sqlite::SqliteConnectOptions};
    use std::str::FromStr;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("legacy-0001.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());

    // Simulate a live v0.1 database running only migration 0001 with populated data
    let opts = SqliteConnectOptions::from_str(&url)
        .unwrap()
        .create_if_missing(true)
        .foreign_keys(true);
    let raw_pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();

    let sql_0001 = include_str!("../migrations/0001_initial.sql");
    raw_pool.execute(sql_0001).await.unwrap();

    // Seed _sqlx_migrations for 0001 so sqlx::migrate! runs only 0002 on upgrade
    raw_pool
        .execute(
            "CREATE TABLE IF NOT EXISTS _sqlx_migrations (
                version BIGINT PRIMARY KEY,
                description TEXT NOT NULL,
                installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                success BOOLEAN NOT NULL,
                checksum BLOB NOT NULL,
                execution_time BIGINT NOT NULL
            )",
        )
        .await
        .unwrap();
    let checksum = {
        use sha2::{Digest, Sha384};
        let mut h = Sha384::new();
        h.update(sql_0001.as_bytes());
        h.finalize().to_vec()
    };
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (1, 'initial', 1, ?, 1)",
    )
    .bind(checksum)
    .execute(&raw_pool)
    .await
    .unwrap();

    let now = "2026-12-01T00:00:00Z";
    sqlx::query(
        "INSERT INTO projects (id, key, name, description, next_issue_number, created_at, updated_at)
         VALUES ('p1', 'LEG', 'Legacy Project', 'Live v0.1 data', 2, ?, ?)",
    )
    .bind(now)
    .bind(now)
    .execute(&raw_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workflow_states (id, project_id, slug, name, category, position, color)
         VALUES ('s1', 'p1', 'todo', 'Todo', 'unstarted', 1, '#999999')",
    )
    .execute(&raw_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO cycles (id, project_id, number, name, status, starts_at, ends_at, created_at, updated_at)
         VALUES ('c1', 'p1', 1, 'Legacy Sprint', 'active', '2026-12-01', '2026-12-14', ?, ?)",
    )
    .bind(now)
    .bind(now)
    .execute(&raw_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO milestones (id, project_id, name, status, created_at, updated_at)
         VALUES ('m1', 'p1', 'v0.1', 'planned', ?, ?)",
    )
    .bind(now)
    .bind(now)
    .execute(&raw_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tickets
         (id, project_id, project_key, number, key_text, kind, title, description_md, state_id,
          priority, board_rank, reporter, cycle_id, milestone_id, created_at, updated_at)
         VALUES ('t1', 'p1', 'LEG', 1, 'LEG-1', 'task', 'Keep me alive', 'important body', 's1',
                 'high', 'n', 'alice', 'c1', 'm1', ?, ?)",
    )
    .bind(now)
    .bind(now)
    .execute(&raw_pool)
    .await
    .unwrap();
    raw_pool.close().await;

    // Upgrade via connect_sqlite (runs 0002_jira_parity.sql automatically)
    let upgraded = connect_sqlite(&DatabaseConfig {
        url,
        max_connections: 2,
    })
    .await
    .expect("0001 -> 0002 upgrade must succeed cleanly");

    let (title, sec_level, enforce, git_provider, storage_mode, git_ref): (
        String,
        String,
        i64,
        String,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT t.title, t.security_level, p.enforce_transitions, p.git_provider, p.storage_mode, p.git_ref
         FROM tickets t JOIN projects p ON p.id = t.project_id
         WHERE t.key_text = 'LEG-1'",
    )
    .fetch_one(&upgraded)
    .await
    .unwrap();
    assert_eq!(title, "Keep me alive");
    assert_eq!(sec_level, "default");
    assert_eq!(enforce, 0);
    assert_eq!(git_provider, "veco");
    assert_eq!(storage_mode, "local");
    assert_eq!(git_ref, "refs/desk/state");

    // Verify new tables exist and accept writes
    let tables_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN
         ('workflow_transitions','cycle_snapshots','state_transitions_log','components',
          'ticket_components','ticket_versions','ticket_key_aliases','project_members',
          'ticket_security_acl','sla_policies','ticket_sla_state','dashboards',
          'dashboard_widgets','intake_forms')",
    )
    .fetch_one(&upgraded)
    .await
    .unwrap();
    assert_eq!(tables_count, 14);
}

#[tokio::test]
async fn git_backed_projects_strict_enforcement_and_orphan_ref_sync() {
    let h = TestHarness::new().await;

    // 1. Creating a project without a Git repo is rejected with 400.
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects",
            Some(json!({ "key": "NOREPO", "name": "No Repo Allowed" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 2. Legacy unbound project blocks ticket creation/editing with 409 until bound.
    let now = "2026-12-01T00:00:00Z";
    sqlx::query(
        "INSERT INTO projects (id, key, name, description, next_issue_number, repo_binding, repo_url, created_at, updated_at)
         VALUES ('legacy-unbound', 'OLD', 'Legacy Unbound', '', 1, NULL, NULL, ?, ?)",
    )
    .bind(now)
    .bind(now)
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workflow_states (id, project_id, slug, name, category, position, color, is_default)
         VALUES ('ws-old-todo', 'legacy-unbound', 'todo', 'Todo', 'unstarted', 1, '#999999', 1)",
    )
    .execute(&h.pool)
    .await
    .unwrap();

    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/tickets",
            Some(json!({ "project": "OLD", "title": "Should be blocked" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Bind repo to legacy project -> ticket creation succeeds; unbinding is rejected.
    let (st, bound) = h
        .req(
            Method::PATCH,
            "/api/v1/projects/OLD",
            Some(json!({ "repo_binding": "servworks/legacy" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bound["repo_binding"], "servworks/legacy");

    let (st, _) = h
        .req(
            Method::PATCH,
            "/api/v1/projects/OLD",
            Some(json!({ "repo_binding": "", "repo_url": "" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, created) = h
        .req(
            Method::POST,
            "/api/v1/tickets",
            Some(json!({ "project": "OLD", "title": "Now allowed" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(created["key_text"], "OLD-1");

    // 3. In-.git storage mode (`refs/desk/state`) pushes to and pulls from a bare remote repo.
    let remote_dir = h.tmp.path().join("remote-repo.git");
    let init_out = std::process::Command::new("git")
        .args(["init", "--bare"])
        .arg(&remote_dir)
        .output()
        .expect("git must be installed");
    assert!(init_out.status.success());
    let remote_url = format!("file://{}", remote_dir.display());

    let (st, git_proj) = h
        .req(
            Method::POST,
            "/api/v1/projects",
            Some(json!({
                "key": "GITP",
                "name": "Git Backed Project",
                "git_provider": "git",
                "repo_url": remote_url,
                "storage_mode": "git"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(git_proj["storage_mode"], "git");
    assert_eq!(git_proj["git_ref"], "refs/desk/state");

    let (st, t1) = h
        .req(
            Method::POST,
            "/api/v1/tickets",
            Some(json!({
                "project": "GITP",
                "title": "Persist inside orphan ref",
                "description_md": "Stored in refs/desk/state",
                "labels": ["git-native"]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(t1["key_text"], "GITP-1");

    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/tickets/GITP-1/comments",
            Some(json!({ "body_md": "Comment inside .git" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, sync_res) = h
        .req(Method::POST, "/api/v1/projects/GITP/git-sync", None)
        .await;
    assert_eq!(st, StatusCode::OK, "git-sync failed: {sync_res}");
    assert_eq!(sync_res["exported_tickets"], 1);
    assert_eq!(sync_res["pushed"], true);

    // Inspect remote bare repo directly: refs/desk/state exists with ticket JSON; main does not.
    let ls_tree = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&remote_dir)
        .args(["ls-tree", "-r", "--name-only", "refs/desk/state"])
        .output()
        .unwrap();
    assert!(ls_tree.status.success());
    let tree_files = String::from_utf8_lossy(&ls_tree.stdout);
    assert!(tree_files.contains("project.json"), "tree: {tree_files}");
    assert!(
        tree_files.contains("tickets/GITP-1.json"),
        "tree: {tree_files}"
    );

    let main_check = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&remote_dir)
        .args(["rev-parse", "--verify", "--quiet", "refs/heads/main"])
        .output()
        .unwrap();
    assert!(!main_check.status.success());

    // Inspect git-state endpoint.
    let (st, git_state) = h
        .req(Method::GET, "/api/v1/projects/GITP/git-state", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(git_state["commit_sha"].is_string());

    // Create a second project pointing to the same remote and pull tickets from refs/desk/state.
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects",
            Some(json!({
                "key": "MIRR",
                "name": "Mirrored From Git",
                "git_provider": "git",
                "repo_url": remote_url,
                "storage_mode": "git"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, pull_res) = h
        .req(Method::POST, "/api/v1/projects/MIRR/git-sync", None)
        .await;
    assert_eq!(st, StatusCode::OK, "mirror git-sync failed: {pull_res}");
    assert_eq!(pull_res["imported_tickets"], 1);

    let (st, imported_list) = h
        .req(Method::GET, "/api/v1/tickets?project=MIRR", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let arr = imported_list.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["title"], "Persist inside orphan ref");

    // 4. Git Accounts CRUD supports both token and auto-generated SSH keys without leaking secrets.
    let (st, ssh_info) = h
        .req(Method::GET, "/api/v1/integrations/git/ssh-key", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ssh_info["configured"], false);

    let (st, acct) = h
        .req(
            Method::POST,
            "/api/v1/integrations/git/accounts",
            Some(json!({
                "name": "Veco Token",
                "provider": "veco",
                "base_url": "https://veco.bresilla.com",
                "username": "desk-bot",
                "auth_mode": "token",
                "token": "secret-token-1234"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(acct["auth_mode"], "token");
    assert_eq!(acct["has_token"], true);
    assert_eq!(acct["has_ssh_key"], false);
    assert_eq!(acct["token_hint"], "••••1234");
    assert!(acct.get("token").is_none());
    let aid = acct["id"].as_str().unwrap().to_owned();

    let (st, ssh_acct) = h
        .req(
            Method::POST,
            "/api/v1/integrations/git/accounts",
            Some(json!({
                "name": "Veco SSH",
                "provider": "veco",
                "base_url": "https://veco.bresilla.com",
                "username": "git",
                "auth_mode": "ssh",
                "generate_ssh_key": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "ssh account failed: {ssh_acct}");
    assert_eq!(ssh_acct["auth_mode"], "ssh");
    assert_eq!(ssh_acct["has_ssh_key"], true);
    assert!(
        ssh_acct["ssh_public_key"]
            .as_str()
            .unwrap_or("")
            .starts_with("ssh-ed25519 ")
    );
    assert!(ssh_acct.get("ssh_private_key").is_none());
    let sid = ssh_acct["id"].as_str().unwrap().to_owned();

    let (st, list) = h
        .req(Method::GET, "/api/v1/integrations/git/accounts", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 2);

    let (st, _) = h
        .req(
            Method::DELETE,
            &format!("/api/v1/integrations/git/accounts/{aid}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = h
        .req(
            Method::DELETE,
            &format!("/api/v1/integrations/git/accounts/{sid}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
}
