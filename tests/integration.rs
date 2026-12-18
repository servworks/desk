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
    _tmp: TempDir,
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
        let state = AppState::from_config(cfg, pool).await.unwrap();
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
            _tmp: tmp,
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
