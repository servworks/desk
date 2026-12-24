pub mod admin;
pub mod artifacts;
pub mod auth_api;
pub mod checks;
pub mod integrations;
pub mod ops;
pub mod planning;
pub mod plans;
pub mod projects;
pub mod reports;
pub mod schema;
pub mod state;
pub mod tickets;

use std::{
    collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::atomic::Ordering, time::Duration,
};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use oath::{
    observability::{ReadyzResponse, is_direct_loopback},
    revocation::{RevocationPollerConfig, spawn_revocation_poller},
    tls::{install_pq_crypto_provider, load_tls_acceptor},
};
use tokio::net::TcpListener;
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};

use crate::{
    config::ServerConfig,
    db::{connect_sqlite, health_check},
    error::ApiError,
    server::state::{AppState, revoke_token_cascade},
    storage::{local_storage_healthy, run_sqlite_backup},
};

pub fn deserialize_double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    serde::Deserialize::deserialize(de).map(Some)
}

pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        // Schema & auth
        .route("/schema", get(schema::get_schema))
        .route("/auth/whoami", get(auth_api::whoami))
        .route("/auth/cli-login", get(auth_api::cli_login))
        .route("/auth/cli-exchange", post(auth_api::cli_exchange))
        .route(
            "/auth/ssh-keys",
            get(auth_api::list_ssh_keys).post(auth_api::add_ssh_key),
        )
        .route("/auth/ssh-keys/{id}", delete(auth_api::delete_ssh_key))
        .route("/auth/ssh/challenge", post(auth_api::ssh_challenge))
        .route("/auth/ssh/verify", post(auth_api::ssh_verify))
        .route(
            "/tokens",
            get(auth_api::list_tokens).post(auth_api::create_token),
        )
        .route(
            "/tokens/{jti}",
            get(auth_api::get_token).delete(auth_api::revoke_token),
        )
        .route("/tokens/{jti}/rotate", post(auth_api::rotate_token))
        .route("/admin/backup", post(auth_api::admin_backup))
        .route(
            "/admin/artifacts/sweep",
            post(artifacts::admin_sweep_artifacts),
        )
        .route(
            "/internal/revocations",
            post(auth_api::receive_revocation_webhook),
        )
        // Projects & configuration
        .route(
            "/projects",
            get(projects::list_projects).post(projects::create_project),
        )
        .route(
            "/projects/{key}",
            get(projects::get_project)
                .patch(projects::update_project)
                .delete(projects::delete_project),
        )
        .route(
            "/projects/{key}/git-state",
            get(projects::get_project_git_state),
        )
        .route("/projects/{key}/git-sync", post(projects::sync_project_git))
        .route(
            "/projects/{key}/states",
            get(projects::list_states).post(projects::create_state),
        )
        .route(
            "/projects/{key}/states/{id}",
            patch(projects::update_state).delete(projects::delete_state),
        )
        .route(
            "/projects/{key}/labels",
            get(projects::list_labels).post(projects::create_label),
        )
        .route(
            "/projects/{key}/labels/{id}",
            delete(projects::delete_label),
        )
        .route(
            "/projects/{key}/fields",
            get(projects::list_fields).post(projects::create_field),
        )
        .route(
            "/projects/{key}/fields/{id}",
            delete(projects::delete_field),
        )
        .route(
            "/projects/{key}/templates",
            get(projects::list_templates).post(projects::create_template),
        )
        .route(
            "/projects/{key}/templates/{id}",
            delete(projects::delete_template),
        )
        .route(
            "/projects/{key}/automations",
            get(projects::list_automations).post(projects::create_automation),
        )
        .route(
            "/projects/{key}/automations/{id}",
            patch(projects::update_automation).delete(projects::delete_automation),
        )
        .route(
            "/projects/{key}/transitions",
            get(projects::list_transitions).post(projects::create_transition),
        )
        .route(
            "/projects/{key}/transitions/{id}",
            delete(projects::delete_transition),
        )
        .route(
            "/projects/{key}/components",
            get(projects::list_components).post(projects::create_component),
        )
        .route(
            "/projects/{key}/components/{id}",
            delete(projects::delete_component),
        )
        .route(
            "/projects/{key}/members",
            get(projects::list_members).post(projects::upsert_member),
        )
        .route(
            "/projects/{key}/members/{sub}",
            delete(projects::delete_member),
        )
        .route(
            "/projects/{key}/sla-policies",
            get(projects::list_sla_policies).post(projects::create_sla_policy),
        )
        .route(
            "/projects/{key}/sla-policies/{id}",
            delete(projects::delete_sla_policy),
        )
        .route(
            "/projects/{key}/intake-forms",
            get(projects::list_intake_forms).post(projects::create_intake_form),
        )
        .route(
            "/projects/{key}/intake-forms/{id}",
            delete(projects::delete_intake_form),
        )
        // Agile reports & analytics
        .route(
            "/projects/{key}/reports/burndown",
            get(reports::report_burndown),
        )
        .route(
            "/projects/{key}/reports/burnup",
            get(reports::report_burnup),
        )
        .route(
            "/projects/{key}/reports/velocity",
            get(reports::report_velocity),
        )
        .route("/projects/{key}/reports/cfd", get(reports::report_cfd))
        .route(
            "/projects/{key}/reports/cycle-time",
            get(reports::report_cycle_time),
        )
        .route(
            "/projects/{key}/reports/created-vs-resolved",
            get(reports::report_created_vs_resolved),
        )
        .route(
            "/projects/{key}/dashboard",
            get(ops::project_dashboard_summary),
        )
        .route("/projects/{key}/export", get(ops::export_project))
        .route("/projects/{key}/import", post(ops::import_project))
        // Planning: cycles, milestones, triage
        .route(
            "/projects/{key}/cycles",
            get(planning::list_cycles).post(planning::create_cycle),
        )
        .route("/projects/{key}/cycles/{id}", patch(planning::update_cycle))
        .route(
            "/projects/{key}/cycles/{id}/rollover",
            post(planning::rollover_cycle),
        )
        .route(
            "/projects/{key}/milestones",
            get(planning::list_milestones).post(planning::create_milestone),
        )
        .route(
            "/projects/{key}/milestones/{id}",
            patch(planning::update_milestone).delete(planning::delete_milestone),
        )
        .route(
            "/projects/{key}/milestones/{id}/changelog",
            get(planning::milestone_changelog),
        )
        .route("/projects/{key}/triage", get(planning::list_triage))
        // Deterministic plans, waves, frontier & project artifacts
        .route(
            "/projects/{key}/plans/validate",
            post(plans::validate_plan_handler),
        )
        .route(
            "/projects/{key}/plans/apply",
            post(plans::apply_plan_handler),
        )
        .route("/projects/{key}/plans", get(plans::list_plans))
        .route("/projects/{key}/ready", get(tickets::ready_tickets))
        .route("/projects/{key}/blocked", get(tickets::blocked_tickets))
        .route(
            "/projects/{key}/artifacts",
            get(artifacts::list_project_artifacts),
        )
        .route("/plans/{key}", get(plans::get_plan))
        .route("/plans/{key}/waves", get(plans::get_plan_waves))
        .route(
            "/plans/{key}/artifacts",
            get(artifacts::list_plan_artifacts).post(artifacts::upload_plan_artifact),
        )
        // Tickets & subresources
        .route(
            "/tickets",
            get(tickets::list_tickets).post(tickets::create_ticket),
        )
        .route("/tickets/bulk", post(tickets::bulk_update_tickets))
        .route(
            "/tickets/{key}",
            get(tickets::get_ticket)
                .patch(tickets::update_ticket)
                .delete(tickets::delete_ticket),
        )
        .route("/tickets/{key}/move", post(tickets::move_ticket))
        .route("/tickets/{key}/clone", post(tickets::clone_ticket))
        .route(
            "/tickets/{key}/move-project",
            post(tickets::move_ticket_project),
        )
        .route(
            "/tickets/{key}/watchers",
            get(tickets::list_watchers).post(tickets::add_watcher),
        )
        .route(
            "/tickets/{key}/watchers/{sub}",
            delete(tickets::remove_watcher),
        )
        .route("/tickets/{key}/context", get(tickets::get_ticket_context))
        .route("/tickets/{key}/claim", post(tickets::claim_ticket))
        .route("/tickets/{key}/heartbeat", post(tickets::heartbeat_ticket))
        .route("/tickets/{key}/release", post(tickets::release_ticket))
        .route("/tickets/{key}/close", post(tickets::close_ticket))
        .route(
            "/tickets/{key}/checks",
            get(checks::list_checks).post(checks::create_check),
        )
        .route("/tickets/{key}/checks/{id}", delete(checks::delete_check))
        .route(
            "/tickets/{key}/checks/{id}/report",
            post(checks::report_check),
        )
        .route(
            "/tickets/{key}/triage/{action}",
            post(planning::triage_action),
        )
        .route(
            "/tickets/{key}/comments",
            get(tickets::list_comments).post(tickets::create_comment),
        )
        .route(
            "/tickets/{key}/comments/{id}",
            patch(tickets::update_comment).delete(tickets::delete_comment),
        )
        .route(
            "/tickets/{key}/comments/{id}/reactions",
            post(tickets::toggle_reaction),
        )
        .route(
            "/tickets/{key}/checklist",
            get(tickets::list_checklist).post(tickets::create_checklist_item),
        )
        .route(
            "/tickets/{key}/checklist/{id}",
            patch(tickets::update_checklist_item).delete(tickets::delete_checklist_item),
        )
        .route(
            "/tickets/{key}/links",
            get(tickets::list_links).post(tickets::create_link),
        )
        .route("/tickets/{key}/links/{id}", delete(tickets::delete_link))
        .route(
            "/tickets/{key}/dev-links",
            get(tickets::list_dev_links).post(tickets::create_dev_link),
        )
        .route(
            "/tickets/{key}/dev-links/{id}",
            delete(tickets::delete_dev_link),
        )
        .route(
            "/tickets/{key}/attachments",
            get(artifacts::list_ticket_artifacts).post(artifacts::upload_ticket_artifact),
        )
        .route(
            "/tickets/{key}/attachments/{id}",
            get(artifacts::download_ticket_artifact).delete(artifacts::delete_artifact),
        )
        .route(
            "/artifacts/{id}",
            patch(artifacts::update_artifact).delete(artifacts::delete_artifact),
        )
        .route(
            "/artifacts/{id}/download",
            get(artifacts::download_ticket_artifact),
        )
        .route(
            "/tickets/{key}/worklogs",
            get(tickets::list_worklogs).post(tickets::create_worklog),
        )
        .route(
            "/tickets/{key}/worklogs/{id}",
            patch(tickets::update_worklog).delete(tickets::delete_worklog),
        )
        .route("/tickets/{key}/activity", get(tickets::list_activity))
        // Views, dashboards, intake forms, inbox, SSE
        .route(
            "/views",
            get(projects::list_views).post(projects::create_view),
        )
        .route("/views/{id}", delete(projects::delete_view))
        .route(
            "/dashboards",
            get(ops::list_dashboards).post(ops::create_dashboard),
        )
        .route("/dashboards/{id}", delete(ops::delete_dashboard))
        .route("/dashboards/{id}/widgets", post(ops::add_dashboard_widget))
        .route(
            "/intake/{slug}",
            get(ops::get_intake_form).post(ops::submit_intake_form),
        )
        .route("/inbox", get(planning::list_inbox))
        .route("/inbox/read-all", post(planning::mark_inbox_read_all))
        .route("/inbox/{id}/read", post(planning::mark_inbox_read))
        .route("/events", get(planning::sse_events))
        // Webhooks & sibling protocol seams
        .route("/webhooks/git", post(integrations::webhook_git))
        .route("/webhooks/cast", post(integrations::webhook_cast))
        .route(
            "/webhooks/outbound",
            get(integrations::list_outbound_webhooks).post(integrations::create_outbound_webhook),
        )
        .route(
            "/webhooks/outbound/{id}",
            delete(integrations::delete_outbound_webhook),
        )
        .route("/integrations/git/repos", get(integrations::list_git_repos))
        .route(
            "/integrations/git/ssh-key",
            get(integrations::get_server_ssh_key),
        )
        .route(
            "/integrations/git/accounts",
            get(integrations::list_git_accounts).post(integrations::create_git_account),
        )
        .route(
            "/integrations/git/accounts/{id}",
            delete(integrations::delete_git_account),
        )
        .route(
            "/integrations/git/accounts/{id}/test",
            post(integrations::test_git_account),
        )
        .route(
            "/integrations/veco/import-issue",
            post(integrations::import_veco_issue),
        )
        .route(
            "/integrations/bank/versions",
            get(integrations::bank_versions),
        );

    let body_limit = state
        .config
        .storage
        .max_attachment_bytes
        .saturating_add(1024 * 1024);

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
        .route(
            "/.well-known/halo-plugin.json",
            get(schema::halo_plugin_discovery),
        )
        .nest("/api/v1", api)
        .layer(middleware::from_fn_with_state(state.clone(), request_guard))
        .layer(RequestBodyLimitLayer::new(body_limit))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn request_guard(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    state
        .metrics
        .http_requests_total
        .fetch_add(1, Ordering::Relaxed);
    if !state.config.allowed_hosts.is_empty()
        && let Some(host_hdr) = req.headers().get("host").and_then(|h| h.to_str().ok())
    {
        let host = host_hdr
            .split(':')
            .next()
            .unwrap_or(host_hdr)
            .to_ascii_lowercase();
        let ok = state
            .config
            .allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host));
        if !ok {
            return Err(ApiError::BadRequest(format!(
                "host {host:?} is not allowed"
            )));
        }
    }
    Ok(next.run(req).await)
}

async fn healthz() -> &'static str {
    "ok\n"
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let mut checks = BTreeMap::new();
    let db_ok = health_check(&state.pool).await.is_ok();
    checks.insert("sqlite".into(), if db_ok { "ok" } else { "error" }.into());
    let storage_ok = match &state.store {
        crate::storage::AttachmentStore::Local { dir } => local_storage_healthy(dir),
        crate::storage::AttachmentStore::S3 { .. } => true,
    };
    checks.insert(
        "storage".into(),
        if storage_ok { "ok" } else { "error" }.into(),
    );
    let (ready, body) = ReadyzResponse::new("desk", env!("CARGO_PKG_VERSION"), checks);
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(body))
}

async fn metrics_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<String, ApiError> {
    if !is_direct_loopback(Some(peer.ip()), &headers) {
        let principal = state.authenticate(&headers, Some(peer)).await?;
        principal.require_admin()?;
    }
    Ok(state.metrics.render_prometheus())
}

pub async fn run_serve(config_path: PathBuf, check_config: bool) -> Result<()> {
    let cfg = ServerConfig::load_from_path(&config_path)?;
    if check_config {
        eprintln!("desk config {} is valid.", config_path.display());
        return Ok(());
    }
    cfg.validate_runtime_files()?;
    install_pq_crypto_provider();

    let pool = connect_sqlite(&cfg.database).await?;
    let state = AppState::from_config(cfg.clone(), pool).await?;

    // Background JWKS refresh loop.
    if let (Some(jwks), Some(tc)) = (state.jwks.clone(), cfg.auth.token.as_ref()) {
        let interval = Duration::from_secs(tc.jwks_refresh_secs.max(30));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                if let Err(err) = jwks.refresh().await {
                    tracing::warn!(%err, "PQ JWKS refresh failed");
                }
            }
        });
    }

    // Background revocation feed poller.
    if let Some(ref tc) = cfg.auth.token
        && let Some(ref rev_url) = tc.revocations_url
    {
        let poller_cfg = RevocationPollerConfig::new(
            rev_url.clone(),
            None,
            tc.revocations_bearer_token_file.clone(),
            Duration::from_secs(60),
        );
        let pool_clone = state.pool.clone();
        spawn_revocation_poller(poller_cfg, move |entries| {
            let pool = pool_clone.clone();
            async move {
                let now = oath::token::unix_now() as i64;
                for e in entries {
                    let _ = revoke_token_cascade(
                        &pool,
                        &e.jti,
                        &e.subject,
                        "revoked-feed",
                        "EXTERNAL",
                        e.expires_at,
                        e.revoked_at.unwrap_or(now),
                    )
                    .await;
                }
                Ok(())
            }
        });
    }

    // Background SLA breach sweep, daily cycle snapshots, and hourly artifact TTL GC.
    {
        let pool_sla = state.pool.clone();
        let store_gc = state.store.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            let mut tick_count: u64 = 0;
            loop {
                ticker.tick().await;
                let _ = crate::domain::sla::sweep_sla_breaches(&pool_sla).await;
                if tick_count.is_multiple_of(60) {
                    let _ = reports::record_daily_cycle_snapshots(&pool_sla).await;
                    match crate::storage::gc::sweep_expired_artifacts(&pool_sla, &store_gc).await {
                        Ok(rep) if rep.marked_expired > 0 || rep.deleted_blobs > 0 => {
                            tracing::info!(
                                marked_expired = rep.marked_expired,
                                deleted_blobs = rep.deleted_blobs,
                                kept_shared = rep.kept_shared_blobs,
                                "swept expired artifacts"
                            );
                        }
                        Err(err) => tracing::warn!(%err, "artifact GC sweep failed"),
                        _ => {}
                    }
                }
                tick_count = tick_count.wrapping_add(1);
            }
        });
    }

    // Background encrypted SQLite backup scheduler.
    if let Some(backup_cfg) = cfg.backup.clone() {
        let pool_clone = state.pool.clone();
        tokio::spawn(async move {
            let mut ticker =
                tokio::time::interval(backup_cfg.interval.max(Duration::from_secs(300)));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match run_sqlite_backup(&pool_clone, &backup_cfg).await {
                    Ok(key) => tracing::info!(%key, "completed scheduled encrypted SQLite backup"),
                    Err(err) => tracing::error!(%err, "scheduled SQLite backup failed"),
                }
            }
        });
    }

    let addr = cfg.listen_addr()?;
    let app = build_router(state);
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding {addr}"))?;
    tracing::info!(%addr, "desk server listening");

    if let Some(ref tls_cfg) = cfg.tls {
        let acceptor = load_tls_acceptor(&tls_cfg.cert_file, &tls_cfg.key_file)?;
        loop {
            let (stream, peer) = listener.accept().await?;
            let acceptor = acceptor.clone();
            let svc = app.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let io = hyper_util::rt::TokioIo::new(tls_stream);
                let hyper_svc = hyper::service::service_fn(
                    move |mut req: hyper::Request<hyper::body::Incoming>| {
                        let mut svc = svc.clone();
                        req.extensions_mut().insert(ConnectInfo(peer));
                        async move {
                            use tower::Service as _;
                            let axum_req = req.map(axum::body::Body::new);
                            svc.call(axum_req).await
                        }
                    },
                );
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(io, hyper_svc)
                .await;
            });
        }
    } else {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .context("running desk HTTP server")
    }
}
