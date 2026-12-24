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

#[tokio::test]
async fn auth_cli_login_exchange_preserves_admin_and_desk_access() {
    let h = TestHarness::new().await;

    // whoami returns standard fields including service and exp
    let (st, who) = h.req(Method::GET, "/api/v1/auth/whoami", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(who["sub"], "alice");
    assert_eq!(who["admin"], true);
    assert_eq!(who["service"], "desk");
    assert!(who["jti"].is_string());
    assert!(who["exp"].is_u64());
    assert!(who["groups"].is_array());

    // cli_login accepts `callback` (oath::client::run_web_login standard)
    let state_cb = "state-callback-0123456789abcdef";
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/auth/cli-login?callback=http%3A%2F%2F127.0.0.1%3A9999%2Fcallback&state={state_cb}"
        ))
        .header("authorization", format!("Bearer {}", h.admin_token))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let loc = resp.headers().get("location").unwrap().to_str().unwrap();
    let parsed_loc = url::Url::parse(loc).unwrap();
    let code_cb = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    // cli_exchange preserves admin=true and DeskAccess claims
    let (st, ex) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/auth/cli-exchange",
            &[],
            Some(json!({ "code": code_cb, "state": state_cb })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let web_tok = ex["token"].as_str().unwrap();
    let (st, who_web) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/auth/whoami",
            &[("authorization", &format!("Bearer {web_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(who_web["sub"], "alice");
    assert_eq!(who_web["admin"], true);
    assert_eq!(who_web["desk"]["create_project"], true);

    // cli_login rejects requests missing `callback` (e.g. legacy `redirect_uri`)
    let state_redir = "state-redirect-0123456789abcdef";
    let mut req2 = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/auth/cli-login?redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&state={state_redir}"
        ))
        .header("authorization", format!("Bearer {}", h.admin_token))
        .body(Body::empty())
        .unwrap();
    req2.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp2 = h.app.clone().oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn tokens_crud_rbac_and_ssh_verify_parent_jti_revocation_cascade() {
    let h = TestHarness::new().await;

    // 1. Admin creates a scoped non-admin token via POST /api/v1/tokens
    let (st, created) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({
                "sub": "bob",
                "name": "bob-scoped",
                "ttl_seconds": 1800,
                "claims": {
                    "admin": false,
                    "desk": {
                        "create_project": false,
                        "projects": {
                            "ENG": { "read": true, "triage": false, "write": false, "admin": false }
                        }
                    }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "create token failed: {created}");
    let bob_tok = created["token"].as_str().unwrap().to_owned();
    let bob_jti = created["jti"].as_str().unwrap().to_owned();

    // 2. GET /api/v1/tokens and GET /api/v1/tokens/{jti}
    let (st, listed) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/tokens",
            &[("authorization", &format!("Bearer {bob_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(listed["tokens"].as_array().unwrap().len(), 1);
    assert_eq!(listed["tokens"][0]["jti"], bob_jti);

    let (st, got) = h
        .req_with_headers(
            Method::GET,
            &format!("/api/v1/tokens/{bob_jti}"),
            &[("authorization", &format!("Bearer {bob_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got["subject"], "bob");

    // 3. Non-admin cannot mint an escalated token or escalated SSH key
    let (st, _) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/tokens",
            &[("authorization", &format!("Bearer {bob_tok}"))],
            Some(json!({
                "admin": true,
                "name": "escalate"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Generate an ed25519 SSH keypair for bob
    let key_dir = tempfile::tempdir().unwrap();
    let priv_path = key_dir.path().join("id_ed25519");
    let pub_path = key_dir.path().join("id_ed25519.pub");
    let keygen = std::process::Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-f"])
        .arg(&priv_path)
        .output()
        .expect("ssh-keygen must be available");
    assert!(keygen.status.success());
    let pub_key = std::fs::read_to_string(&pub_path)
        .unwrap()
        .trim()
        .to_owned();

    // Escalated SSH key registration rejected for bob (trying to gain write on ENG or create_project)
    let (st, _) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/auth/ssh-keys",
            &[("authorization", &format!("Bearer {bob_tok}"))],
            Some(json!({
                "name": "escalated-key",
                "public_key": pub_key,
                "claims": {
                    "admin": false,
                    "desk": {
                        "create_project": true,
                        "projects": { "ENG": { "read": true, "write": true } }
                    }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Valid subset SSH key registration succeeds and records parent_jti + expires_at
    let (st, ssh_rec) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/auth/ssh-keys",
            &[("authorization", &format!("Bearer {bob_tok}"))],
            Some(json!({
                "name": "bob-laptop",
                "public_key": pub_key,
                "audiences": ["desk"],
                "claims": {
                    "admin": false,
                    "desk": {
                        "create_project": false,
                        "projects": { "ENG": { "read": true } }
                    }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "add ssh key failed: {ssh_rec}");
    assert_eq!(ssh_rec["parent_jti"], bob_jti);
    assert!(ssh_rec["expires_at"].is_i64());

    // Helper to run challenge + sign + verify
    let sign_challenge = |challenge: &str, ns: &str| -> String {
        let msg_path = key_dir.path().join("msg.txt");
        let sig_path = key_dir.path().join("msg.txt.sig");
        let _ = std::fs::remove_file(&sig_path);
        std::fs::write(&msg_path, challenge.as_bytes()).unwrap();
        let status = std::process::Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&priv_path)
            .args(["-n", ns])
            .arg(&msg_path)
            .stdin(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::read_to_string(&sig_path).unwrap()
    };

    // 4. ssh_verify succeeds while parent_jti is active and preserves capped perms (no create_project!)
    let (st, ch1) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/auth/ssh/challenge",
            &[],
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let sig1 = sign_challenge(
        ch1["challenge"].as_str().unwrap(),
        ch1["namespace"].as_str().unwrap(),
    );
    let (st, ver1) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/auth/ssh/verify",
            &[],
            Some(json!({
                "challenge_id": ch1["challenge_id"],
                "public_key": pub_key,
                "signature": sig1,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "ssh verify failed: {ver1}");
    let ssh_tok = ver1["token"].as_str().unwrap();
    let (st, ssh_who) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/auth/whoami",
            &[("authorization", &format!("Bearer {ssh_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ssh_who["sub"], "bob");
    assert_eq!(ssh_who["admin"], false);
    assert_eq!(ssh_who["desk"]["create_project"], false);
    assert_eq!(ssh_who["desk"]["projects"]["ENG"]["read"], true);
    assert_eq!(ssh_who["desk"]["projects"]["ENG"]["write"], false);

    // 5. Rotate bob's parent token via POST /api/v1/tokens/{jti}/rotate -> old jti is revoked!
    let (st, rotated) = h
        .req_with_headers(
            Method::POST,
            &format!("/api/v1/tokens/{bob_jti}/rotate"),
            &[("authorization", &format!("Bearer {bob_tok}"))],
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "rotate failed: {rotated}");
    assert_eq!(rotated["rotated_from"], bob_jti);
    let new_bob_jti = rotated["jti"].as_str().unwrap().to_owned();
    let new_bob_tok = rotated["token"].as_str().unwrap().to_owned();

    // 6. Because parent_jti (bob_jti) is now revoked, ssh_verify MUST reject with 401!
    let (st, ch2) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/auth/ssh/challenge",
            &[],
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let sig2 = sign_challenge(
        ch2["challenge"].as_str().unwrap(),
        ch2["namespace"].as_str().unwrap(),
    );
    let (st, _) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/auth/ssh/verify",
            &[],
            Some(json!({
                "challenge_id": ch2["challenge_id"],
                "public_key": pub_key,
                "signature": sig2,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 7. POST /api/v1/admin/backup requires admin and returns 503 when backup.s3 is unconfigured;
    //    ssh_tok is transitively revoked because its parent_jti (bob_jti) was revoked on rotation.
    let (st, _) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/auth/whoami",
            &[("authorization", &format!("Bearer {ssh_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/admin/backup",
            &[("authorization", &format!("Bearer {new_bob_tok}"))],
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = h
        .req(Method::POST, "/api/v1/admin/backup", Some(json!({})))
        .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);

    // 8. DELETE /api/v1/tokens/{new_bob_jti} revokes replacement token
    let (st, _) = h
        .req_with_headers(
            Method::DELETE,
            &format!("/api/v1/tokens/{new_bob_jti}"),
            &[("authorization", &format!("Bearer {new_bob_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/auth/whoami",
            &[("authorization", &format!("Bearer {new_bob_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 9. GET /api/v1/schema lists new endpoints
    let (st, schema) = h.req(Method::GET, "/api/v1/schema", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(schema["paths"]["/api/v1/tokens"].is_object());
    assert!(schema["paths"]["/api/v1/tokens/{jti}"].is_object());
    assert!(schema["paths"]["/api/v1/tokens/{jti}/rotate"].is_object());
    assert!(schema["paths"]["/api/v1/admin/backup"].is_object());
}

#[test]
fn cli_zero_secrets_in_xdg_config_home_and_valid_json_output() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_home = tmp.path().join("xdg-config");
    let state_home = tmp.path().join("xdg-state");
    let runtime_dir = tmp.path().join("xdg-runtime");
    let bin = env!("CARGO_BIN_EXE_desk");

    // 1. `desk --json auth login` writes config under XDG_CONFIG_HOME with ZERO tokens,
    //    and stores the secret strictly under XDG_STATE_HOME/oath/tokens.toml.
    let secret_tok = "eyJhbGciOiJIUzUxMiJ9.eyJzdWIiOiJhbGljZSIsImV4cCI6NDEwMjQ0NDgwMH0.sig";
    let login_out = std::process::Command::new(bin)
        .env("XDG_CONFIG_HOME", &cfg_home)
        .env("XDG_STATE_HOME", &state_home)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .env("DESK_TOKEN", secret_tok)
        .args([
            "--json",
            "auth",
            "login",
            "local",
            "http://127.0.0.1:8070",
            "--set-default",
        ])
        .output()
        .expect("running desk auth login");
    assert!(
        login_out.status.success(),
        "login failed: {}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    let login_json: Value = serde_json::from_slice(&login_out.stdout)
        .expect("desk --json auth login must output valid JSON");
    assert_eq!(login_json["profile"], "local");
    assert_eq!(login_json["authenticated"], true);

    let config_file = cfg_home.join("desk/config.toml");
    let config_raw = std::fs::read_to_string(&config_file).unwrap();
    assert!(
        !config_raw.contains(secret_tok),
        "secret token leaked into XDG_CONFIG_HOME: {config_raw}"
    );
    let state_file = state_home.join("oath/tokens.toml");
    assert!(state_file.exists(), "state token file must exist");
    let state_raw = std::fs::read_to_string(&state_file).unwrap();
    assert!(state_raw.contains(secret_tok));

    // 2. `desk --json auth profile ls` outputs valid JSON
    let prof_out = std::process::Command::new(bin)
        .env("XDG_CONFIG_HOME", &cfg_home)
        .env("XDG_STATE_HOME", &state_home)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .args(["--json", "auth", "profile", "ls"])
        .output()
        .unwrap();
    assert!(prof_out.status.success());
    let prof_json: Value = serde_json::from_slice(&prof_out.stdout)
        .expect("desk --json auth profile ls must output valid JSON");
    assert_eq!(prof_json.as_array().unwrap().len(), 1);
    assert_eq!(prof_json[0]["name"], "local");

    // 3. `desk --json admin token keygen` outputs valid JSON
    let kg_out = std::process::Command::new(bin)
        .args(["--json", "admin", "token", "keygen", "--alg", "hs512"])
        .output()
        .unwrap();
    assert!(kg_out.status.success());
    let kg_json: Value = serde_json::from_slice(&kg_out.stdout)
        .expect("desk --json admin token keygen must output valid JSON");
    assert_eq!(kg_json["alg"], "hs512");
    assert!(kg_json["key"].as_str().is_some_and(|s| !s.is_empty()));

    // 4. `desk --json admin token keygen --alg mldsa65 --out <file>` writes secret + <file>.pub
    let key_out_path = tmp.path().join("mldsa65.key");
    let pq_out = std::process::Command::new(bin)
        .args([
            "--json",
            "admin",
            "token",
            "keygen",
            "--alg",
            "mldsa65",
            "--out",
            key_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        pq_out.status.success(),
        "mldsa65 keygen failed: {}",
        String::from_utf8_lossy(&pq_out.stderr)
    );
    let pq_json: Value = serde_json::from_slice(&pq_out.stdout).unwrap();
    let pub_path = oath::token::pubkey_path_for(&key_out_path);
    assert!(key_out_path.exists());
    assert!(pub_path.exists());
    assert_eq!(pq_json["pubkey_path"], pub_path.display().to_string());
    assert!(
        oath::token::load_mldsa65_secret_file(&key_out_path).is_ok(),
        "generated secret must parse as ML-DSA-65 seed"
    );
    assert!(
        oath::token::load_mldsa65_pubkey_file(&pub_path).is_ok(),
        "generated pubkey must parse as ML-DSA-65 public key"
    );
}

#[tokio::test]
async fn token_ttl_caps_atomic_rotate_viewer_scoping_and_external_self_revoke() {
    let h = TestHarness::new().await;

    // Mint a short-lived (600s) viewer token for bob on FOO
    let (st, created) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({
                "sub": "bob",
                "name": "bob-viewer",
                "ttl_seconds": 600,
                "audiences": ["desk", "veco"],
                "claims": {
                    "admin": false,
                    "desk": {
                        "create_project": false,
                        "projects": {
                            "FOO": { "read": true, "triage": false, "write": false, "admin": false }
                        }
                    }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "create bob viewer: {created}");
    let bob_tok = created["token"].as_str().unwrap().to_owned();
    let bob_jti = created["jti"].as_str().unwrap().to_owned();
    let bob_exp = created["expires_at"].as_u64().unwrap();

    // Non-admin viewer passing `projects: ["FOO"]` mints a viewer token and clamps TTL to caller exp
    let (st, child) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/tokens",
            &[("authorization", &format!("Bearer {bob_tok}"))],
            Some(json!({
                "name": "bob-sub",
                "projects": ["FOO"],
                "ttl_seconds": 999_999
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "viewer sub-mint failed: {child}");
    let child_exp = child["expires_at"].as_u64().unwrap();
    assert!(
        child_exp <= bob_exp,
        "child exp {child_exp} must not exceed caller exp {bob_exp}"
    );
    let child_tok = child["token"].as_str().unwrap().to_owned();
    let (st, child_who) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/auth/whoami",
            &[("authorization", &format!("Bearer {child_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(child_who["desk"]["projects"]["FOO"]["read"], true);
    assert_eq!(child_who["desk"]["projects"]["FOO"]["write"], false);

    // Non-admin viewer requesting a project they have no access to is rejected
    let (st, _) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/tokens",
            &[("authorization", &format!("Bearer {bob_tok}"))],
            Some(json!({ "projects": ["BAR"] })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Expired token cannot be rotated by non-admin (409 Conflict)
    let expired_jti = uuid::Uuid::now_v7().to_string();
    let past = oath::token::unix_now() as i64 - 60;
    sqlx::query(
        "INSERT INTO tokens (jti, subject, name, alg, scopes_json, created_at, expires_at) VALUES (?, 'bob', 'expired', 'HS512', '{\"admin\":false}', ?, ?)",
    )
    .bind(&expired_jti)
    .bind(past - 600)
    .bind(past)
    .execute(&h.pool)
    .await
    .unwrap();
    let (st, _) = h
        .req_with_headers(
            Method::POST,
            &format!("/api/v1/tokens/{expired_jti}/rotate"),
            &[("authorization", &format!("Bearer {bob_tok}"))],
            Some(json!({ "ttl_seconds": 3600 })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Atomic concurrent rotation: exactly one wins (200), the other loses (409), TTL capped & audiences preserved
    let rotate_uri = format!("/api/v1/tokens/{bob_jti}/rotate");
    let bob_auth = format!("Bearer {bob_tok}");
    let bob_hdrs = [("authorization", bob_auth.as_str())];
    let ((st1, v1), (st2, v2)) = tokio::join!(
        h.req_with_headers(
            Method::POST,
            &rotate_uri,
            &bob_hdrs,
            Some(json!({ "ttl_seconds": 999_999 })),
        ),
        h.req_with_headers(
            Method::POST,
            &rotate_uri,
            &bob_hdrs,
            Some(json!({ "ttl_seconds": 999_999 })),
        ),
    );
    let mut statuses = [st1, st2];
    statuses.sort_by_key(|s| s.as_u16());
    assert_eq!(statuses[0], StatusCode::OK);
    assert!(
        matches!(statuses[1], StatusCode::CONFLICT | StatusCode::UNAUTHORIZED),
        "loser of concurrent self-rotation must fail with 409 or 401, got {:?}",
        statuses[1]
    );
    let winner = if st1 == StatusCode::OK { &v1 } else { &v2 };
    assert!(winner["expires_at"].as_u64().unwrap() <= bob_exp);
    assert_eq!(winner["audiences"], json!(["desk", "veco"]));

    // Non-admin can self-revoke an active external/Gate bearer token not yet in Desk's tokens table
    let (st, ext_created) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "sub": "carol", "name": "ext-sim", "ttl_seconds": 600 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let ext_tok = ext_created["token"].as_str().unwrap().to_owned();
    let ext_jti = ext_created["jti"].as_str().unwrap().to_owned();
    // Delete row to simulate an externally issued Gate JWT not stored locally
    sqlx::query("DELETE FROM tokens WHERE jti = ?")
        .bind(&ext_jti)
        .execute(&h.pool)
        .await
        .unwrap();
    let (st, _) = h
        .req_with_headers(
            Method::DELETE,
            &format!("/api/v1/tokens/{ext_jti}"),
            &[("authorization", &format!("Bearer {ext_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    // Subsequent auth with that external token is rejected via tombstone row
    let (st, _) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/auth/whoami",
            &[("authorization", &format!("Bearer {ext_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn transitive_parent_jti_cascade_cycle_safety_and_cli_login_hardening() {
    let h = TestHarness::new().await;

    // 1. CSRF Sec-Fetch-Site: cross-site rejected on cli-login (403)
    let state_val = "0123456789abcdef_state";
    let (st, _) = h
        .req_with_headers(
            Method::GET,
            &format!(
                "/api/v1/auth/cli-login?callback=http%3A%2F%2F127.0.0.1%3A43210%2Fcb&state={state_val}"
            ),
            &[
                ("authorization", &format!("Bearer {}", h.admin_token)),
                ("sec-fetch-site", "cross-site"),
            ],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Callback URL validation rejects port 0, query string, fragment, and >2048 chars
    for bad_cb in [
        "http%3A%2F%2F127.0.0.1%3A0%2Fcb",
        "http%3A%2F%2F127.0.0.1%3A43210%2Fcb%3Ffoo%3Dbar",
        "http%3A%2F%2F127.0.0.1%3A43210%2Fcb%23frag",
    ] {
        let (st, _) = h
            .req_with_headers(
                Method::GET,
                &format!("/api/v1/auth/cli-login?callback={bad_cb}&state={state_val}"),
                &[("authorization", &format!("Bearer {}", h.admin_token))],
                None,
            )
            .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "bad callback {bad_cb} must fail"
        );
    }
    let long_cb = format!("http://127.0.0.1:43210/{}", "a".repeat(2050));
    let (st, _) = h
        .req_with_headers(
            Method::GET,
            &format!("/api/v1/auth/cli-login?callback={long_cb}&state={state_val}"),
            &[("authorization", &format!("Bearer {}", h.admin_token))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 2. Root -> Child -> Grandchild token chain + pending cli-login code
    let (st, root) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "sub": "dave", "name": "root", "ttl_seconds": 900 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let root_tok = root["token"].as_str().unwrap().to_owned();
    let root_jti = root["jti"].as_str().unwrap().to_owned();
    let root_exp = root["expires_at"].as_u64().unwrap();

    let (st, child) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/tokens",
            &[("authorization", &format!("Bearer {root_tok}"))],
            Some(json!({ "name": "child", "ttl_seconds": 800 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let child_tok = child["token"].as_str().unwrap().to_owned();

    let (st, grand) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/tokens",
            &[("authorization", &format!("Bearer {child_tok}"))],
            Some(json!({ "name": "grandchild", "ttl_seconds": 700 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let grand_tok = grand["token"].as_str().unwrap().to_owned();

    // Start cli-login flow using child_tok: first one exchanged before revocation checks TTL clamp
    let mut req_ok = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/auth/cli-login?callback=http%3A%2F%2F127.0.0.1%3A43210%2Fcb&state={state_val}"
        ))
        .header("authorization", format!("Bearer {child_tok}"))
        .body(Body::empty())
        .unwrap();
    req_ok
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp_ok = h.app.clone().oneshot(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::TEMPORARY_REDIRECT);
    let loc_ok =
        url::Url::parse(resp_ok.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let code_ok = loc_ok
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let (st, ex_ok) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/auth/cli-exchange",
            &[],
            Some(json!({ "code": code_ok, "state": state_val })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ex_ok["exp"].as_u64().unwrap() <= root_exp);
    let web_tok = ex_ok["token"].as_str().unwrap().to_owned();

    // Start a second cli-login code that will be exchanged AFTER root is revoked
    let mut req_late = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/auth/cli-login?callback=http%3A%2F%2F127.0.0.1%3A43210%2Fcb&state={state_val}"
        ))
        .header("authorization", format!("Bearer {child_tok}"))
        .body(Body::empty())
        .unwrap();
    req_late
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp_late = h.app.clone().oneshot(req_late).await.unwrap();
    assert_eq!(resp_late.status(), StatusCode::TEMPORARY_REDIRECT);
    let loc_late = url::Url::parse(
        resp_late
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let code_late = loc_late
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    // Revoke root via DELETE /api/v1/tokens/{root_jti} -> cascades to child, grandchild, web_tok, and blocks code_late
    let (st, _) = h
        .req(Method::DELETE, &format!("/api/v1/tokens/{root_jti}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);

    for tok in [&child_tok, &grand_tok, &web_tok] {
        let (st, _) = h
            .req_with_headers(
                Method::GET,
                "/api/v1/auth/whoami",
                &[("authorization", &format!("Bearer {tok}"))],
                None,
            )
            .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    let (st, _) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/auth/cli-exchange",
            &[],
            Some(json!({ "code": code_late, "state": state_val })),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 3. Cycle-safe & depth-capped fail-closed is_revoked_chain_pool
    let now = oath::token::unix_now() as i64;
    sqlx::query(
        "INSERT INTO tokens (jti, subject, name, alg, scopes_json, parent_jti, created_at, expires_at) VALUES ('cyc-a', 'x', 'a', 'HS512', '{}', 'cyc-b', ?, ?), ('cyc-b', 'x', 'b', 'HS512', '{}', 'cyc-a', ?, ?)",
    )
    .bind(now)
    .bind(now + 600)
    .bind(now)
    .bind(now + 600)
    .execute(&h.pool)
    .await
    .unwrap();
    assert!(
        desk::server::state::is_revoked_chain_pool(&h.pool, "cyc-a")
            .await
            .unwrap(),
        "cyclic parent_jti must fail closed"
    );

    // Chain deeper than 16 hops must fail closed
    for i in 0..18 {
        let jti = format!("deep-{i}");
        let parent = (i > 0).then(|| format!("deep-{}", i - 1));
        sqlx::query(
            "INSERT INTO tokens (jti, subject, name, alg, scopes_json, parent_jti, created_at, expires_at) VALUES (?, 'x', 'd', 'HS512', '{}', ?, ?, ?)",
        )
        .bind(&jti)
        .bind(&parent)
        .bind(now)
        .bind(now + 600)
        .execute(&h.pool)
        .await
        .unwrap();
    }
    assert!(
        desk::server::state::is_revoked_chain_pool(&h.pool, "deep-17")
            .await
            .unwrap(),
        "parent_jti chain exceeding depth 16 must fail closed"
    );

    // Revocation webhook cascades to descendant tokens
    let (st, w_root) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "sub": "erin", "name": "wh-root", "ttl_seconds": 600 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let w_root_tok = w_root["token"].as_str().unwrap().to_owned();
    let w_root_jti = w_root["jti"].as_str().unwrap().to_owned();
    let (st, w_child) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/tokens",
            &[("authorization", &format!("Bearer {w_root_tok}"))],
            Some(json!({ "name": "wh-child", "ttl_seconds": 500 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let w_child_tok = w_child["token"].as_str().unwrap().to_owned();

    let wh_body = serde_json::to_vec(&json!({ "jti": w_root_jti, "subject": "erin" })).unwrap();
    let wh_sig = sign_hmac(&h.rev_secret, &wh_body);
    let mut wh_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/internal/revocations")
        .header(header::CONTENT_TYPE, "application/json")
        .header(oath::token::REVOCATION_SIGNATURE_HEADER, wh_sig)
        .body(Body::from(wh_body))
        .unwrap();
    wh_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let wh_resp = h.app.clone().oneshot(wh_req).await.unwrap();
    assert_eq!(wh_resp.status(), StatusCode::OK);

    let (st, _) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/auth/whoami",
            &[("authorization", &format!("Bearer {w_child_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn dashboard_widget_idor_global_labels_double_option_and_project_repo_edit() {
    let h = TestHarness::new().await;

    // Create a project and a non-admin member token for bob
    let (st, proj) = h
        .req(
            Method::POST,
            "/api/v1/projects",
            Some(json!({
                "key": "OPS",
                "name": "Ops",
                "repo_binding": "servworks/old-repo"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(proj["repo_binding"], "servworks/old-repo");
    assert_eq!(
        proj["repo_url"],
        "https://veco.bresilla.com/servworks/old-repo.git"
    );

    let (st, bob) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "sub": "bob", "name": "bob-member", "projects": ["OPS"] })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let bob_tok = bob["token"].as_str().unwrap().to_owned();

    // 1. Dashboard widget IDOR: alice owns dashboard, bob gets 403, missing gets 404, owner gets 201
    let (st, dash) = h
        .req(
            Method::POST,
            "/api/v1/dashboards",
            Some(json!({ "name": "Alice Dash", "shared": true })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let dash_id = dash["id"].as_str().unwrap();

    let (st, _) = h
        .req_with_headers(
            Method::POST,
            &format!("/api/v1/dashboards/{dash_id}/widgets"),
            &[("authorization", &format!("Bearer {bob_tok}"))],
            Some(json!({ "kind": "counter", "title": "Injected" })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/dashboards/does-not-exist/widgets",
            Some(json!({ "kind": "counter", "title": "Ghost" })),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _) = h
        .req(
            Method::POST,
            &format!("/api/v1/dashboards/{dash_id}/widgets"),
            Some(json!({ "kind": "counter", "title": "Legit" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // 2. Global labels require admin for create (global: true) and delete (project_id IS NULL)
    let (st, _) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/projects/OPS/labels",
            &[("authorization", &format!("Bearer {bob_tok}"))],
            Some(json!({ "name": "global-bad", "global": true })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, glbl) = h
        .req(
            Method::POST,
            "/api/v1/projects/OPS/labels",
            Some(json!({ "name": "global-ok", "global": true })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let glbl_id = glbl["id"].as_str().unwrap();

    let (st, _) = h
        .req_with_headers(
            Method::DELETE,
            &format!("/api/v1/projects/OPS/labels/{glbl_id}"),
            &[("authorization", &format!("Bearer {bob_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = h
        .req(
            Method::DELETE,
            &format!("/api/v1/projects/OPS/labels/{glbl_id}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 3. project edit --repo: changing repo_binding re-derives repo_url; changing repo_url re-derives repo_binding
    let (st, upd1) = h
        .req(
            Method::PATCH,
            "/api/v1/projects/OPS",
            Some(json!({ "repo_binding": "servworks/new-repo" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(upd1["repo_binding"], "servworks/new-repo");
    assert_eq!(
        upd1["repo_url"],
        "https://veco.bresilla.com/servworks/new-repo.git"
    );

    let (st, upd2) = h
        .req(
            Method::PATCH,
            "/api/v1/projects/OPS",
            Some(json!({ "repo_url": "https://github.com/acme/widget.git" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(upd2["git_provider"], "github");
    assert_eq!(upd2["repo_binding"], "acme/widget");
    assert_eq!(upd2["repo_url"], "https://github.com/acme/widget.git");

    // 4. Option<Option<T>> explicit null clears fields while omitted fields remain untouched
    let (st, ticket) = h
        .req(
            Method::POST,
            "/api/v1/tickets",
            Some(json!({
                "project": "OPS",
                "title": "Clearable fields",
                "assignee": "bob",
                "estimate_points": 5.0,
                "due_at": "2026-12-31"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let tkey = ticket["key_text"].as_str().unwrap();

    // Clear assignee + estimate_points with null, omit due_at -> due_at preserved
    let (st, patched) = h
        .req(
            Method::PATCH,
            &format!("/api/v1/tickets/{tkey}"),
            Some(json!({ "assignee": null, "estimate_points": null })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(patched["assignee"].is_null());
    assert!(patched["estimate_points"].is_null());
    assert_eq!(patched["due_at"], "2026-12-31");

    // Re-assign then clear via bulk update
    let (st, _) = h
        .req(
            Method::PATCH,
            &format!("/api/v1/tickets/{tkey}"),
            Some(json!({ "assignee": "alice" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/tickets/bulk",
            Some(json!({ "tickets": [tkey], "assignee": null })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, detail) = h
        .req(Method::GET, &format!("/api/v1/tickets/{tkey}"), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(detail["ticket"]["assignee"].is_null());

    // Milestone Option<Option<T>> clearing
    let (st, ms) = h
        .req(
            Method::POST,
            "/api/v1/projects/OPS/milestones",
            Some(json!({
                "name": "v2.0",
                "target_date": "2027-01-15",
                "bank_version": "2.0.0"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let ms_id = ms["id"].as_str().unwrap();
    let (st, ms_upd) = h
        .req(
            Method::PATCH,
            &format!("/api/v1/projects/OPS/milestones/{ms_id}"),
            Some(json!({ "bank_version": null })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ms_upd["bank_version"].is_null());
    assert_eq!(ms_upd["target_date"], "2027-01-15");

    // Workflow state wip_limit Option<Option<i64>> clearing
    let (st, ws) = h
        .req(
            Method::POST,
            "/api/v1/projects/OPS/states",
            Some(json!({ "name": "Review", "category": "started", "wip_limit": 3 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let ws_id = ws["id"].as_str().unwrap();
    let (st, ws_upd) = h
        .req(
            Method::PATCH,
            &format!("/api/v1/projects/OPS/states/{ws_id}"),
            Some(json!({ "wip_limit": null })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ws_upd["wip_limit"].is_null());
}

#[tokio::test]
async fn legacy_audience_rotation_cascade_revoke_dominance_and_repo_edge_cases() {
    let h = TestHarness::new().await;
    let now = oath::token::unix_now() as i64;

    // 1. Legacy token (audiences_json IS NULL) stays ["desk"] when rotated by multi-audience caller
    let (st, multi_admin) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({
                "sub": "alice",
                "name": "multi-aud-admin",
                "audiences": ["desk", "veco", "bank"],
                "ttl_seconds": 900,
                "claims": { "admin": true }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let multi_admin_tok = multi_admin["token"].as_str().unwrap().to_owned();

    let legacy_jti = uuid::Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO tokens (jti, subject, name, alg, scopes_json, audiences_json, created_at, expires_at) VALUES (?, 'frank', 'legacy', 'HS512', '{\"admin\":false}', NULL, ?, ?)",
    )
    .bind(&legacy_jti)
    .bind(now)
    .bind(now + 600)
    .execute(&h.pool)
    .await
    .unwrap();

    let (st, rotated_legacy) = h
        .req_with_headers(
            Method::POST,
            &format!("/api/v1/tokens/{legacy_jti}/rotate"),
            &[("authorization", &format!("Bearer {multi_admin_tok}"))],
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "legacy rotate failed: {rotated_legacy}");
    assert_eq!(rotated_legacy["audiences"], json!(["desk"]));

    // Non-admin multi-audience caller rotating a legacy token also stays ["desk"]
    let (st, frank_multi) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({
                "sub": "frank",
                "name": "frank-multi",
                "audiences": ["desk", "veco"],
                "ttl_seconds": 900,
                "claims": { "admin": false }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let frank_multi_tok = frank_multi["token"].as_str().unwrap().to_owned();
    let legacy_jti_2 = uuid::Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO tokens (jti, subject, name, alg, scopes_json, audiences_json, created_at, expires_at) VALUES (?, 'frank', 'legacy2', 'HS512', '{\"admin\":false}', NULL, ?, ?)",
    )
    .bind(&legacy_jti_2)
    .bind(now)
    .bind(now + 600)
    .execute(&h.pool)
    .await
    .unwrap();
    let (st, rotated_legacy_2) = h
        .req_with_headers(
            Method::POST,
            &format!("/api/v1/tokens/{legacy_jti_2}/rotate"),
            &[("authorization", &format!("Bearer {frank_multi_tok}"))],
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rotated_legacy_2["audiences"], json!(["desk"]));

    // 2. Rotating parent cascades revoked_at to descendants and rejects rotating a revoked child (409)
    let (st, parent) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "sub": "grace", "name": "parent", "ttl_seconds": 900 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let parent_tok = parent["token"].as_str().unwrap().to_owned();
    let parent_jti = parent["jti"].as_str().unwrap().to_owned();

    let (st, child) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/tokens",
            &[("authorization", &format!("Bearer {parent_tok}"))],
            Some(json!({ "name": "child", "ttl_seconds": 800 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let child_tok = child["token"].as_str().unwrap().to_owned();
    let child_jti = child["jti"].as_str().unwrap().to_owned();

    let (st, grand) = h
        .req_with_headers(
            Method::POST,
            "/api/v1/tokens",
            &[("authorization", &format!("Bearer {child_tok}"))],
            Some(json!({ "name": "grandchild", "ttl_seconds": 700 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let grand_tok = grand["token"].as_str().unwrap().to_owned();
    let grand_jti = grand["jti"].as_str().unwrap().to_owned();

    let (st, rot_parent) = h
        .req(
            Method::POST,
            &format!("/api/v1/tokens/{parent_jti}/rotate"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let new_parent_tok = rot_parent["token"].as_str().unwrap().to_owned();

    // New parent token works; old descendants are marked revoked and rejected
    let (st, _) = h
        .req_with_headers(
            Method::GET,
            "/api/v1/auth/whoami",
            &[("authorization", &format!("Bearer {new_parent_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    for (desc_jti, desc_tok) in [(&child_jti, &child_tok), (&grand_jti, &grand_tok)] {
        let rev_at: Option<i64> = sqlx::query_scalar("SELECT revoked_at FROM tokens WHERE jti = ?")
            .bind(desc_jti)
            .fetch_one(&h.pool)
            .await
            .unwrap();
        assert!(
            rev_at.is_some(),
            "descendant {desc_jti} must have revoked_at set"
        );
        let (st, _) = h
            .req_with_headers(
                Method::GET,
                "/api/v1/auth/whoami",
                &[("authorization", &format!("Bearer {desc_tok}"))],
                None,
            )
            .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    // Rotating a revoked child returns 409 Conflict
    let (st, _) = h
        .req(
            Method::POST,
            &format!("/api/v1/tokens/{child_jti}/rotate"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Ancestor-revoked token whose own revoked_at is NULL still returns 409 Conflict on rotate
    let anc_parent = uuid::Uuid::now_v7().to_string();
    let anc_child = uuid::Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO tokens (jti, subject, name, alg, scopes_json, created_at, expires_at, revoked_at) VALUES (?, 'grace', 'rev-p', 'HS512', '{}', ?, ?, ?)",
    )
    .bind(&anc_parent)
    .bind(now)
    .bind(now + 600)
    .bind(now)
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tokens (jti, subject, name, alg, scopes_json, parent_jti, created_at, expires_at) VALUES (?, 'grace', 'orphan-c', 'HS512', '{}', ?, ?, ?)",
    )
    .bind(&anc_child)
    .bind(&anc_parent)
    .bind(now)
    .bind(now + 600)
    .execute(&h.pool)
    .await
    .unwrap();
    let (st, _) = h
        .req(
            Method::POST,
            &format!("/api/v1/tokens/{anc_child}/rotate"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Concurrent rotation by a separate caller deterministically yields [200, 409]
    let (st, conc_tok) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({ "sub": "grace", "name": "conc-target", "ttl_seconds": 600 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let conc_jti = conc_tok["jti"].as_str().unwrap().to_owned();
    let conc_uri = format!("/api/v1/tokens/{conc_jti}/rotate");
    let ((c_st1, _), (c_st2, _)) = tokio::join!(
        h.req(Method::POST, &conc_uri, Some(json!({}))),
        h.req(Method::POST, &conc_uri, Some(json!({}))),
    );
    let mut c_statuses = [c_st1, c_st2];
    c_statuses.sort_by_key(|s| s.as_u16());
    assert_eq!(c_statuses, [StatusCode::OK, StatusCode::CONFLICT]);

    // 3. Non-admin viewer cannot revoke same-subject admin token, wider-audience token, or malformed scopes_json
    let (st, heidi_admin) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({
                "sub": "heidi",
                "name": "heidi-admin",
                "ttl_seconds": 900,
                "claims": { "admin": true }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let heidi_admin_jti = heidi_admin["jti"].as_str().unwrap().to_owned();

    let (st, heidi_viewer) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({
                "sub": "heidi",
                "name": "heidi-viewer",
                "ttl_seconds": 900,
                "audiences": ["desk"],
                "claims": {
                    "admin": false,
                    "desk": {
                        "create_project": false,
                        "projects": {
                            "OPS": { "read": true, "triage": false, "write": false, "admin": false }
                        }
                    }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let heidi_viewer_tok = heidi_viewer["token"].as_str().unwrap().to_owned();

    let (st, _) = h
        .req_with_headers(
            Method::DELETE,
            &format!("/api/v1/tokens/{heidi_admin_jti}"),
            &[("authorization", &format!("Bearer {heidi_viewer_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let bad_json_jti = uuid::Uuid::now_v7().to_string();
    sqlx::query(
        "INSERT INTO tokens (jti, subject, name, alg, scopes_json, created_at, expires_at) VALUES (?, 'heidi', 'corrupt', 'HS512', '{not-valid-json', ?, ?)",
    )
    .bind(&bad_json_jti)
    .bind(now)
    .bind(now + 600)
    .execute(&h.pool)
    .await
    .unwrap();
    let (st, _) = h
        .req_with_headers(
            Method::DELETE,
            &format!("/api/v1/tokens/{bad_json_jti}"),
            &[("authorization", &format!("Bearer {heidi_viewer_tok}"))],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = h
        .req_with_headers(
            Method::POST,
            &format!("/api/v1/tokens/{bad_json_jti}/rotate"),
            &[("authorization", &format!("Bearer {heidi_viewer_tok}"))],
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. update_project repo re-derivation edge cases
    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects",
            Some(json!({
                "key": "REP",
                "name": "Repo Edge",
                "repo_binding": "servworks/rep"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // Clearing repo_binding without repo_url is rejected (400)
    let (st, _) = h
        .req(
            Method::PATCH,
            "/api/v1/projects/REP",
            Some(json!({ "repo_binding": null })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Providing both repo_binding and repo_url without git_provider infers provider from repo_url
    let (st, upd) = h
        .req(
            Method::PATCH,
            "/api/v1/projects/REP",
            Some(json!({
                "repo_binding": "acme/rep",
                "repo_url": "https://github.com/acme/rep.git"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(upd["git_provider"], "github");
    assert_eq!(upd["repo_binding"], "acme/rep");
    assert_eq!(upd["repo_url"], "https://github.com/acme/rep.git");

    // Clearing repo_binding while providing a new repo_url infers binding and provider
    let (st, upd2) = h
        .req(
            Method::PATCH,
            "/api/v1/projects/REP",
            Some(json!({
                "repo_binding": null,
                "repo_url": "https://gitlab.com/org/other.git"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(upd2["git_provider"], "gitlab");
    assert_eq!(upd2["repo_binding"], "org/other");
    assert_eq!(upd2["repo_url"], "https://gitlab.com/org/other.git");
}

#[tokio::test]
async fn deterministic_plan_waves_claims_checks_artifacts_and_git_v2() {
    let h = TestHarness::new().await;

    // Create bare Git remote and git-backed project for refs/desk/state v2 verification.
    let remote_dir = h.tmp.path().join("plan-remote.git");
    let init_out = std::process::Command::new("git")
        .args(["init", "--bare"])
        .arg(&remote_dir)
        .output()
        .expect("git must be installed");
    assert!(init_out.status.success());
    let remote_url = format!("file://{}", remote_dir.display());

    let (st, proj) = h
        .req(
            Method::POST,
            "/api/v1/projects",
            Some(json!({
                "key": "PLAN",
                "name": "Plan Engine Test",
                "git_provider": "git",
                "repo_url": remote_url,
                "storage_mode": "git"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "create project failed: {proj}");
    assert_eq!(proj["artifact_retention_days"], 30);
    assert_eq!(proj["require_checks_on_close"], 1);

    // 1. Validate rejects invalid, cyclic, and same-wave overlapping plans.
    let cyclic_toml = r#"
schema_version = 1
project = "PLAN"

[plan]
slug = "bad-cycle"
title = "Cyclic Plan"
goal = "Must be rejected"

[[plan.checks]]
id = "c1"
kind = "command"
label = "Check"
command = "true"
required = true

[[tasks]]
id = "a"
title = "Task A"
depends_on = ["b"]
acceptance = ["ok"]

[[tasks]]
id = "b"
title = "Task B"
depends_on = ["a"]
acceptance = ["ok"]
"#;
    let (st, rep) = h
        .req(
            Method::POST,
            "/api/v1/projects/PLAN/plans/validate",
            Some(json!({ "raw": cyclic_toml })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["ok"], false);
    assert!(!rep["errors"].as_array().unwrap().is_empty());

    let overlap_toml = r#"
schema_version = 1
project = "PLAN"

[plan]
slug = "bad-overlap"
title = "Overlap Plan"
goal = "Detect same-wave collision"

[[plan.checks]]
id = "c1"
kind = "command"
label = "Check"
command = "true"
required = true

[[tasks]]
id = "a"
title = "Task A"
target_files = ["src/shared.rs"]
acceptance = ["ok"]

[[tasks]]
id = "b"
title = "Task B"
target_files = ["src/shared.rs"]
acceptance = ["ok"]
"#;
    let (st, rep_ov) = h
        .req(
            Method::POST,
            "/api/v1/projects/PLAN/plans/validate",
            Some(json!({ "raw": overlap_toml })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep_ov["ok"], false);

    // Valid multi-wave plan TOML.
    let valid_toml = r#"
schema_version = 1
project = "PLAN"

[plan]
slug = "agent-workflow"
title = "Deterministic Agent Workflow"
goal = "Ship multi-wave execution with verified checks and clean artifacts."
spec_md = "Canonical technical specification."

[[plan.checks]]
id = "plan-walkthrough"
kind = "artifact_present"
artifact_kind = "walkthrough"
label = "Pinned walkthrough attached"
required = true

[[plan.checks]]
id = "plan-cast-ci"
kind = "cast_ci"
cast_repo = "servworks/plan-demo"
cast_attr = "desk"
label = "Cast CI green"
required = true

[[milestones]]
id = "m1"
name = "v0.4.0"
target_date = "2027-01-15"

[[epics]]
id = "e1"
title = "Core Execution"
milestone = "m1"
description = "Wave execution and checks."

[[tasks]]
id = "t1"
epic = "e1"
title = "Wave 1 Task A"
kind = "task"
priority = "high"
depends_on = []
target_files = ["src/a.rs"]
acceptance = ["Unit test passes", "Walkthrough uploaded"]

[[tasks.checks]]
id = "unit-a"
kind = "command"
label = "Task A unit check"
command = "echo ok"
required = true

[[tasks.checks]]
id = "walk-a"
kind = "artifact_present"
artifact_kind = "walkthrough"
label = "Task A walkthrough"
required = true

[[tasks]]
id = "t2"
epic = "e1"
title = "Wave 1 Task B"
kind = "task"
priority = "medium"
depends_on = []
target_files = ["src/b.rs"]
acceptance = ["Task B complete"]

[[tasks]]
id = "t3"
epic = "e1"
title = "Wave 2 Dependent Task"
kind = "story"
priority = "high"
depends_on = ["t1"]
target_files = ["src/c.rs"]
acceptance = ["Runs after t1 closes"]
"#;

    let (st, val_ok) = h
        .req(
            Method::POST,
            "/api/v1/projects/PLAN/plans/validate",
            Some(json!({ "raw": valid_toml })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val_ok["ok"], true, "validation errors: {val_ok}");
    assert_eq!(val_ok["waves"].as_array().unwrap().len(), 2);
    assert_eq!(val_ok["max_parallelism"], 2);

    // 2. Dry-run apply, real apply, then idempotent re-apply (0 duplicates), plus auto-pinned plan_spec.
    let (st, dry) = h
        .req(
            Method::POST,
            "/api/v1/projects/PLAN/plans/apply",
            Some(json!({ "raw": valid_toml, "dry_run": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["diff"]["plan_action"], "create");
    assert_eq!(dry["diff"]["tasks_created"], 3);

    let (st, applied) = h
        .req(
            Method::POST,
            "/api/v1/projects/PLAN/plans/apply",
            Some(json!({ "raw": valid_toml, "dry_run": false })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "apply failed: {applied}");
    let plan_key = applied["plan_key"].as_str().unwrap().to_owned();
    let t1_key = applied["tickets"]["t1"].as_str().unwrap().to_owned();
    let t2_key = applied["tickets"]["t2"].as_str().unwrap().to_owned();
    let t3_key = applied["tickets"]["t3"].as_str().unwrap().to_owned();
    assert_eq!(applied["diff"]["tasks_created"], 3);
    assert_eq!(applied["diff"]["tasks_updated"], 0);

    // Idempotent re-apply creates 0 duplicates.
    let (st, reapplied) = h
        .req(
            Method::POST,
            "/api/v1/projects/PLAN/plans/apply",
            Some(json!({ "raw": valid_toml, "dry_run": false })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(reapplied["plan_key"], plan_key);
    assert_eq!(reapplied["diff"]["plan_action"], "update");
    assert_eq!(reapplied["diff"]["tasks_created"], 0);
    assert_eq!(reapplied["diff"]["tasks_updated"], 3);
    assert_eq!(reapplied["diff"]["epics_created"], 0);
    assert_eq!(reapplied["diff"]["milestones_created"], 0);

    // Verify auto-pinned plan_spec artifact attached on Plan.
    let (st, plan_atts) = h
        .req(
            Method::GET,
            &format!("/api/v1/plans/{plan_key}/artifacts"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let plan_spec_att = plan_atts
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["kind"] == "plan_spec")
        .expect("plan_spec artifact must be attached");
    assert_eq!(plan_spec_att["pinned"], 1);
    assert!(plan_spec_att["expires_at"].is_null());

    // 3. Frontier (/ready and /blocked) and DQL extensions.
    let (st, ready) = h
        .req(
            Method::GET,
            &format!("/api/v1/projects/PLAN/ready?plan={plan_key}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let ready_keys: Vec<&str> = ready
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["ticket"]["key_text"].as_str())
        .collect();
    assert_eq!(ready_keys, vec![t1_key.as_str(), t2_key.as_str()]);

    let (st, blocked) = h
        .req(
            Method::GET,
            &format!("/api/v1/projects/PLAN/blocked?plan={plan_key}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let blocked_arr = blocked.as_array().unwrap();
    assert_eq!(blocked_arr.len(), 1);
    assert_eq!(blocked_arr[0]["ticket"]["key_text"], t3_key);
    assert_eq!(blocked_arr[0]["blockers"][0]["key"], t1_key);

    // DQL: is:ready, is:blocked, plan:<KEY>, wave:1.
    let (st, dql_ready) = h
        .req(
            Method::GET,
            &format!("/api/v1/tickets?project=PLAN&q=is:ready%20plan:{plan_key}%20wave:1"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let dql_ready_keys: Vec<&str> = dql_ready
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["key_text"].as_str())
        .collect();
    assert_eq!(dql_ready_keys.len(), 2);
    assert!(dql_ready_keys.contains(&t1_key.as_str()));
    assert!(dql_ready_keys.contains(&t2_key.as_str()));

    let (st, dql_blocked) = h
        .req(
            Method::GET,
            &format!("/api/v1/tickets?project=PLAN&q=is:blocked%20plan:{plan_key}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dql_blocked.as_array().unwrap().len(), 1);
    assert_eq!(dql_blocked[0]["key_text"], t3_key);

    // 4. Atomic claim (200 for agent-1, 409 Conflict for agent-2), heartbeat, release.
    let (st, claim1) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t1_key}/claim"),
            Some(json!({ "agent_id": "agent-1", "branch": "feat/t1", "ttl_seconds": 600 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "claim1 failed: {claim1}");
    assert_eq!(claim1["ticket"]["claim_agent_id"], "agent-1");
    assert_eq!(claim1["ticket"]["claim_branch"], "feat/t1");

    let (st, _) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t1_key}/claim"),
            Some(json!({ "agent_id": "agent-2", "ttl_seconds": 600 })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, hb) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t1_key}/heartbeat"),
            Some(json!({ "agent_id": "agent-1", "ttl_seconds": 1200 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hb["claim_agent_id"], "agent-1");

    // Non-owner cannot release without force.
    let (st, _) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t1_key}/release"),
            Some(json!({ "agent_id": "agent-2", "force": false })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, rel) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t1_key}/release"),
            Some(json!({ "agent_id": "agent-1", "force": false })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rel["released"], true);

    // Re-claim t1 so we also verify leases are excluded from git v2 export.
    let (st, _) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t2_key}/claim"),
            Some(json!({ "agent_id": "agent-2", "branch": "feat/t2", "ttl_seconds": 600 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 5. Strict close gate: 409 Conflict while required checks are pending.
    let (st, close_err) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t1_key}/close"),
            Some(json!({ "reason": "trying too early" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "expected 409: {close_err}");

    // Helper for multipart artifact uploads with extra form fields.
    let upload_artifact = |ticket_key: String,
                           filename: String,
                           bytes: Vec<u8>,
                           fields: Vec<(&'static str, String)>| {
        let app = h.app.clone();
        let tok = h.admin_token.clone();
        async move {
            let boundary = "test-art-boundary-999";
            let mut body = Vec::new();
            for (k, v) in fields {
                body.extend_from_slice(
                    format!(
                        "--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n"
                    )
                    .as_bytes(),
                );
            }
            body.extend_from_slice(
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: text/plain\r\n\r\n"
                )
                .as_bytes(),
            );
            body.extend_from_slice(&bytes);
            body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

            let mut req = Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/tickets/{ticket_key}/attachments"))
                .header("authorization", format!("Bearer {tok}"))
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(body))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let raw = resp.into_body().collect().await.unwrap().to_bytes();
            let val: Value = serde_json::from_slice(&raw)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into_owned()));
            (status, val)
        }
    };

    // Upload a `log` artifact with ttl_days=1 and report `unit-a` check as pass.
    let (st, log_att) = upload_artifact(
        t1_key.clone(),
        "unit-a.log".into(),
        b"all unit tests passed\n".to_vec(),
        vec![("kind", "log".into()), ("ttl_days", "1".into())],
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "log upload failed: {log_att}");
    let log_att_id = log_att["id"].as_str().unwrap().to_owned();
    assert_eq!(log_att["kind"], "log");
    assert_eq!(log_att["pinned"], 0);
    assert!(log_att["expires_at"].is_string());

    let (st, rep_chk) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t1_key}/checks/unit-a/report"),
            Some(json!({
                "status": "pass",
                "summary": "exit=0",
                "artifact_id": log_att_id,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep_chk["status"], "pass");

    // Still 409 because `walk-a` (artifact_present: walkthrough) is still pending!
    let (st, _) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t1_key}/close"),
            Some(json!({ "reason": "missing walkthrough" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Upload `walkthrough` artifact -> auto-pinned AND auto-passes both `walk-a` and `plan-walkthrough`!
    let (st, walk_att) = upload_artifact(
        t1_key.clone(),
        "walkthrough.md".into(),
        b"# Walkthrough\nVerified end-to-end.\n".to_vec(),
        vec![("kind", "walkthrough".into())],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "walkthrough upload failed: {walk_att}"
    );
    let walk_att_id = walk_att["id"].as_str().unwrap().to_owned();
    assert_eq!(walk_att["kind"], "walkthrough");
    assert_eq!(walk_att["pinned"], 1);
    assert!(walk_att["expires_at"].is_null());

    // Now closing t1 succeeds and returns Wave 2 ticket t3 in `unlocked_ready`!
    let (st, closed) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t1_key}/close"),
            Some(json!({ "reason": "verified and complete", "resolution": "done" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "close failed: {closed}");
    assert_eq!(closed["ticket"]["state_category"], "completed");
    let unlocked_keys: Vec<&str> = closed["unlocked_ready"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|u| u["key_text"].as_str())
        .collect();
    assert_eq!(unlocked_keys, vec![t3_key.as_str()]);

    // 6. Cast webhook auto-updates `cast_ci` check (`plan-cast-ci`) to `pass`.
    let cast_payload = serde_json::to_vec(&json!({
        "event": "run.succeeded",
        "repo": "servworks/plan-demo",
        "attr": "desk",
        "status": "succeeded",
        "run_id": "cast-run-77",
        "url": "https://cast.example/runs/77"
    }))
    .unwrap();
    let cast_sig = sign_hmac(&h.cast_secret, &cast_payload);
    let mut cast_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/webhooks/cast")
        .header("content-type", "application/json")
        .header("x-cast-signature-256", cast_sig)
        .body(Body::from(cast_payload))
        .unwrap();
    cast_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let cast_resp = h.app.clone().oneshot(cast_req).await.unwrap();
    assert_eq!(cast_resp.status(), StatusCode::OK);

    let (st, plan_checks) = h
        .req(
            Method::GET,
            &format!("/api/v1/tickets/{plan_key}/checks"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let cast_chk = plan_checks
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check_key"] == "plan-cast-ci")
        .unwrap();
    assert_eq!(cast_chk["status"], "pass");
    let walk_chk = plan_checks
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check_key"] == "plan-walkthrough")
        .unwrap();
    assert_eq!(walk_chk["status"], "pass");

    // 7. Artifact TTL expiration + sweep -> 410 Gone tombstone for log, 200 OK for pinned walkthrough.
    sqlx::query("UPDATE attachments SET expires_at = '2020-01-01T00:00:00Z' WHERE id = ?")
        .bind(&log_att_id)
        .execute(&h.pool)
        .await
        .unwrap();

    let (st, sweep) = h
        .req(Method::POST, "/api/v1/admin/artifacts/sweep", None)
        .await;
    assert_eq!(st, StatusCode::OK, "sweep failed: {sweep}");
    assert_eq!(sweep["marked_expired"], 1);
    assert_eq!(sweep["deleted_blobs"], 1);

    // Expired log returns 410 Gone tombstone JSON.
    let (st, tombstone) = h
        .req(
            Method::GET,
            &format!("/api/v1/tickets/{t1_key}/attachments/{log_att_id}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::GONE, "expected 410 Gone: {tombstone}");
    assert_eq!(tombstone["status"], "expired");
    assert_eq!(tombstone["filename"], "unit-a.log");
    assert!(tombstone["sha256"].is_string());

    // Pinned walkthrough remains 200 OK.
    let (st, walk_bytes) = h
        .req(
            Method::GET,
            &format!("/api/v1/artifacts/{walk_att_id}/download"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        walk_bytes
            .as_str()
            .unwrap()
            .contains("Verified end-to-end.")
    );

    // Verify refs/desk/state v2 snapshot has links, checks, lightweight artifact pointers, ZERO binary blobs, ZERO lease fields.
    let (st, sync_res) = h
        .req(Method::POST, "/api/v1/projects/PLAN/git-sync", None)
        .await;
    assert_eq!(st, StatusCode::OK, "git-sync failed: {sync_res}");
    assert_eq!(sync_res["pushed"], true);

    let ls_tree = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&remote_dir)
        .args(["ls-tree", "-r", "--name-only", "refs/desk/state"])
        .output()
        .unwrap();
    assert!(ls_tree.status.success());
    let tree_files: Vec<String> = String::from_utf8_lossy(&ls_tree.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(
        tree_files.iter().all(|f| f.ends_with(".json")),
        "refs/desk/state must contain only JSON metadata (no binary blobs): {tree_files:?}"
    );

    let show_t1 = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&remote_dir)
        .args(["show", &format!("refs/desk/state:tickets/{t1_key}.json")])
        .output()
        .unwrap();
    assert!(show_t1.status.success());
    let t1_doc: Value = serde_json::from_slice(&show_t1.stdout).unwrap();
    assert_eq!(t1_doc["schema_version"], 2);
    assert!(
        t1_doc["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["kind"] == "blocks" && l["target_key"] == t3_key),
        "t1 git doc missing blocks link: {t1_doc}"
    );
    assert!(
        t1_doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["check_key"] == "unit-a" && c["status"] == "pass"),
        "t1 git doc missing check: {t1_doc}"
    );
    let art_ptrs = t1_doc["artifacts"].as_array().unwrap();
    let walk_ptr = art_ptrs
        .iter()
        .find(|a| a["id"] == walk_att_id)
        .expect("t1 git doc missing walkthrough pointer");
    assert!(walk_ptr["sha256"].is_string());
    assert!(walk_ptr["url"].as_str().unwrap().contains(&walk_att_id));
    assert!(walk_ptr.get("bytes").is_none());

    // Claimed ticket t2 must NOT export lease fields into refs/desk/state.
    let show_t2 = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&remote_dir)
        .args(["show", &format!("refs/desk/state:tickets/{t2_key}.json")])
        .output()
        .unwrap();
    assert!(show_t2.status.success());
    let t2_doc: Value = serde_json::from_slice(&show_t2.stdout).unwrap();
    assert!(t2_doc.get("claimed_by").is_none());
    assert!(t2_doc.get("claim_agent_id").is_none());
    assert!(t2_doc.get("claim_expires_at").is_none());
}

#[tokio::test]
async fn audit_regressions_dep_reversal_close_gate_plan_slug_and_rbac() {
    let h = TestHarness::new().await;

    let (st, _) = h
        .req(
            Method::POST,
            "/api/v1/projects",
            Some(json!({
                "key": "AUD",
                "name": "Audit Regressions",
                "git_provider": "git",
                "repo_binding": "acme/aud"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // 1. Plan apply with t2 depending on t1, then re-apply reversing to t1 depending on t2.
    let plan_v1 = r#"
schema_version = 1
project = "AUD"

[plan]
slug = "dep-rev-plan"
title = "Dependency Reversal Plan"
goal = "Verify reversing internal dependencies succeeds."

[[plan.checks]]
id = "goal-ok"
kind = "command"
label = "Goal check"
command = "true"
required = true

[[tasks]]
id = "t1"
title = "First task"
depends_on = []
target_files = ["src/one.rs"]
acceptance = ["done"]

[[tasks.checks]]
id = "req-cmd"
kind = "command"
label = "Required command"
command = "true"
required = true

[[tasks]]
id = "t2"
title = "Second task"
depends_on = ["t1"]
target_files = ["src/two.rs"]
acceptance = ["done"]
"#;

    let (st, applied_v1) = h
        .req(
            Method::POST,
            "/api/v1/projects/AUD/plans/apply",
            Some(json!({ "raw": plan_v1 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "apply v1 failed: {applied_v1}");
    let t1_key = applied_v1["tickets"]["t1"].as_str().unwrap().to_owned();
    let t2_key = applied_v1["tickets"]["t2"].as_str().unwrap().to_owned();

    let plan_v2 = r#"
schema_version = 1
project = "AUD"

[plan]
slug = "dep-rev-plan"
title = "Dependency Reversal Plan"
goal = "Verify reversing internal dependencies succeeds."

[[plan.checks]]
id = "goal-ok"
kind = "command"
label = "Goal check"
command = "true"
required = true

[[tasks]]
id = "t1"
title = "First task"
depends_on = ["t2"]
target_files = ["src/one.rs"]
acceptance = ["done"]

[[tasks.checks]]
id = "req-cmd"
kind = "command"
label = "Required command"
command = "true"
required = true

[[tasks]]
id = "t2"
title = "Second task"
depends_on = []
target_files = ["src/two.rs"]
acceptance = ["done"]
"#;

    let (st, applied_v2) = h
        .req(
            Method::POST,
            "/api/v1/projects/AUD/plans/apply",
            Some(json!({ "raw": plan_v2 })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "reversing plan dependency failed: {applied_v2}"
    );
    let (st, t1_links) = h
        .req(
            Method::GET,
            &format!("/api/v1/tickets/{t1_key}/links"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let links_arr = t1_links.as_array().unwrap();
    assert!(
        links_arr.iter().any(|l| l["direction"] == "incoming"
            && l["kind"] == "blocked_by"
            && l["peer_key"] == t2_key),
        "expected t1 to be blocked_by t2 after reversal: {t1_links}"
    );
    assert!(
        !links_arr.iter().any(|l| l["direction"] == "outgoing"
            && l["kind"] == "blocks"
            && l["peer_key"] == t2_key),
        "stale t1 blocks t2 edge should have been removed: {t1_links}"
    );

    // 2. PATCH, move, and bulk to 'done' are blocked (409) by pending required check on t1.
    let (st, patch_err) = h
        .req(
            Method::PATCH,
            &format!("/api/v1/tickets/{t1_key}"),
            Some(json!({ "state": "done" })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "PATCH to done must fail while required check is pending: {patch_err}"
    );

    let (st, move_err) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t1_key}/move"),
            Some(json!({ "state": "done" })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "move to done must fail while required check is pending: {move_err}"
    );

    let (st, bulk_err) = h
        .req(
            Method::POST,
            "/api/v1/tickets/bulk",
            Some(json!({ "tickets": [&t1_key], "state": "done" })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "bulk update to done must fail while required check is pending: {bulk_err}"
    );

    // 3. POST /api/v1/plans/{slug}/artifacts works by plan slug and rejects non-plan ticket keys.
    let multipart_post = |uri: String, filename: &str, bytes: &[u8]| {
        let app = h.app.clone();
        let tok = h.admin_token.clone();
        let boundary = "plan-slug-boundary-123";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"kind\"\r\n\r\nwalkthrough\r\n\
                 --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\
                 Content-Type: text/markdown\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        async move {
            let mut req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header("authorization", format!("Bearer {tok}"))
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(body))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let raw = resp.into_body().collect().await.unwrap().to_bytes();
            let val: Value = serde_json::from_slice(&raw)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into_owned()));
            (status, val)
        }
    };

    let (st, plan_art) = multipart_post(
        "/api/v1/plans/dep-rev-plan/artifacts".into(),
        "slug-walkthrough.md",
        b"# Uploaded by slug\n",
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "plan slug upload failed: {plan_art}"
    );
    assert_eq!(plan_art["kind"], "walkthrough");

    let (st, slug_list) = h
        .req(Method::GET, "/api/v1/plans/dep-rev-plan/artifacts", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        slug_list
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == plan_art["id"])
    );

    let (st, _) = multipart_post(
        format!("/api/v1/plans/{t1_key}/artifacts"),
        "wrong-kind.md",
        b"not a plan",
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Non-admin cannot force-release another user's active claim, and claiming completed ticket returns 409.
    let (st, _) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t2_key}/claim"),
            Some(json!({ "agent_id": "admin-agent", "branch": "feat/admin", "ttl_seconds": 600 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, bob_tok_res) = h
        .req(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({
                "sub": "bob",
                "name": "bob-writer",
                "ttl_seconds": 600,
                "claims": {
                    "admin": false,
                    "desk": {
                        "projects": {
                            "AUD": { "read": true, "triage": true, "write": true, "admin": false }
                        }
                    }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let bob_tok = bob_tok_res["token"].as_str().unwrap().to_owned();

    let (st, _) = h
        .req_with_headers(
            Method::POST,
            &format!("/api/v1/tickets/{t2_key}/release"),
            &[("authorization", &format!("Bearer {bob_tok}"))],
            Some(json!({ "force": true })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t2_key}/close"),
            Some(json!({ "reason": "done" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = h
        .req(
            Method::POST,
            &format!("/api/v1/tickets/{t2_key}/claim"),
            Some(json!({ "agent_id": "late-agent" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
}
