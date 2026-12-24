use std::{net::SocketAddr, sync::atomic::Ordering};

use axum::{
    Json,
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    db::models::{
        GitAccountRow, GitAccountView, OutboundWebhook, Project, TicketRow, WorkflowState,
    },
    domain::{
        automation::{AutomationContext, evaluate_rules},
        git_store::{
            SshKeySource, derive_ssh_public_key, generate_ed25519_keypair, inspect_ssh_key_file,
            normalize_veco_repo_list, resolve_project_git_auth, resolve_server_ssh_key,
            sync_project_git_ref, test_ssh_connection, validate_auth_mode, validate_git_provider,
        },
        lexorank::rank_between,
        transitions::record_state_transition,
        workflow::extract_ticket_refs,
    },
    error::{ApiError, ApiResult},
    server::{
        projects::resolve_project,
        state::{AppState, now_iso, verify_hmac_sha256},
        tickets::{resolve_ticket, upsert_dev_link},
    },
};

fn verify_webhook_sig(
    configured_secret: Option<&str>,
    headers: &HeaderMap,
    body: &[u8],
    header_names: &[&str],
) -> ApiResult<()> {
    let Some(secret) = configured_secret else {
        return Ok(());
    };
    let sig = header_names
        .iter()
        .find_map(|h| headers.get(*h).and_then(|v| v.to_str().ok()))
        .ok_or_else(|| ApiError::Unauthorized("missing webhook HMAC signature header".into()))?;
    if !verify_hmac_sha256(secret.as_bytes(), body, sig) {
        return Err(ApiError::Unauthorized(
            "invalid webhook HMAC signature".into(),
        ));
    }
    Ok(())
}

async fn transition_ticket_category(
    state: &AppState,
    ticket: &TicketRow,
    category: &str,
    actor: &str,
) {
    let target_ws: Option<WorkflowState> = sqlx::query_as(
        "SELECT * FROM workflow_states WHERE project_id = ? AND category = ? ORDER BY position ASC LIMIT 1",
    )
    .bind(&ticket.project_id)
    .bind(category)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let Some(ws) = target_ws else {
        return;
    };
    if ws.id == ticket.state_id {
        return;
    }
    let now = now_iso();
    let completed_at = if category == "completed" {
        Some(now.clone())
    } else {
        None
    };
    let _ = sqlx::query(
        "UPDATE tickets SET state_id = ?, completed_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&ws.id)
    .bind(&completed_at)
    .bind(&now)
    .bind(&ticket.id)
    .execute(&state.pool)
    .await;
    let from_ws = sqlx::query_as::<_, WorkflowState>("SELECT * FROM workflow_states WHERE id = ?")
        .bind(&ticket.state_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    record_state_transition(
        &state.pool,
        &ticket.id,
        &ticket.project_id,
        from_ws.as_ref(),
        &ws,
        actor,
    )
    .await;
    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            actor,
            "automation.transition",
            json!({ "category": category, "state": ws.slug }),
        )
        .await;
    state.emit_and_dispatch(
        "ticket.updated",
        Some(ticket.project_id.clone()),
        Some(ticket.project_key.clone()),
        Some(ticket.key_text.clone()),
        actor,
        json!({ "key": ticket.key_text, "state": ws.slug }),
    );
}

/// Inbound Git webhook compatible with `veco`, GitHub, and Gitea payloads.
pub async fn webhook_git(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    verify_webhook_sig(
        state.git_webhook_secret.as_deref().map(|s| s.as_str()),
        &headers,
        &body,
        &[
            "x-veco-signature-256",
            "x-hub-signature-256",
            "x-gitea-signature",
        ],
    )?;
    state
        .metrics
        .webhooks_received_total
        .fetch_add(1, Ordering::Relaxed);

    let payload: Value = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("invalid git webhook json: {e}")))?;

    let provider =
        if headers.contains_key("x-veco-event") || headers.contains_key("x-veco-signature-256") {
            "veco"
        } else {
            "git"
        };

    let repo = payload
        .pointer("/repository/full_name")
        .or_else(|| payload.get("repo"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let mut linked_tickets = Vec::new();
    let mut transitioned = Vec::new();

    // If a push touched `refs/desk/*`, pull remote ticket changes into SQLite.
    let pushed_ref = payload.get("ref").and_then(Value::as_str).unwrap_or("");
    if pushed_ref.starts_with("refs/desk/") && !repo.is_empty() {
        let projects: Vec<Project> = sqlx::query_as(
            "SELECT * FROM projects WHERE storage_mode = 'git' AND lower(repo_binding) = lower(?)",
        )
        .bind(&repo)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
        for proj in projects {
            let pool = state.pool.clone();
            let dir = state.config.storage.local_dir.clone();
            let ints = state.config.integrations.clone();
            tokio::spawn(async move {
                let auth = resolve_project_git_auth(&pool, &ints, &proj).await;
                let _ = sync_project_git_ref(&pool, &dir, &proj, auth.as_ref(), "webhook").await;
            });
        }
    }

    // Handle push commits.
    if let Some(commits) = payload.get("commits").and_then(Value::as_array) {
        let git_ref = payload.get("ref").and_then(Value::as_str).unwrap_or("");
        let is_default_branch =
            git_ref.ends_with("/main") || git_ref.ends_with("/master") || git_ref == "main";

        for commit in commits {
            let sha = commit
                .get("id")
                .or_else(|| commit.get("sha"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let msg = commit.get("message").and_then(Value::as_str).unwrap_or("");
            let url = commit.get("url").and_then(Value::as_str).unwrap_or("");
            let first_line = msg.lines().next().unwrap_or(sha);

            for mention in extract_ticket_refs(msg) {
                if let Ok(ticket) = resolve_ticket(&state, &mention.key).await {
                    let _ = upsert_dev_link(
                        &state,
                        &ticket,
                        provider,
                        "commit",
                        sha,
                        &repo,
                        first_line,
                        url,
                        "merged",
                        &json!({ "ref": git_ref }),
                    )
                    .await;
                    let _ = evaluate_rules(
                        &state.pool,
                        "webhook.git",
                        &ticket,
                        &AutomationContext {
                            repo: Some(repo.clone()),
                            branch: Some(git_ref.to_owned()),
                            ci_status: None,
                        },
                        0,
                    )
                    .await;
                    linked_tickets.push(ticket.key_text.clone());
                    if mention.closes && is_default_branch {
                        transition_ticket_category(&state, &ticket, "completed", "webhook:git")
                            .await;
                        transitioned.push(ticket.key_text);
                    }
                }
            }
        }
    }

    // Handle branch references on push (e.g. refs/heads/bresilla/hive-42-fix).
    if let Some(git_ref) = payload.get("ref").and_then(Value::as_str) {
        let branch = git_ref.strip_prefix("refs/heads/").unwrap_or(git_ref);
        let deleted = payload
            .get("deleted")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        for mention in extract_ticket_refs(branch) {
            if let Ok(ticket) = resolve_ticket(&state, &mention.key).await {
                let status = if deleted { "closed" } else { "open" };
                let _ = upsert_dev_link(
                    &state,
                    &ticket,
                    provider,
                    "branch",
                    branch,
                    &repo,
                    branch,
                    "",
                    status,
                    &json!({ "ref": git_ref }),
                )
                .await;
                if !deleted {
                    transition_ticket_category(&state, &ticket, "started", "webhook:git").await;
                }
                linked_tickets.push(ticket.key_text);
            }
        }
    }

    // Handle Radicle patch or Pull Request events.
    if let Some(obj) = payload.get("patch").or_else(|| payload.get("pull_request")) {
        let kind = if payload.get("patch").is_some() {
            "patch"
        } else {
            "pr"
        };
        let ext_id = obj
            .get("id")
            .and_then(|v| {
                v.as_str()
                    .map(ToOwned::to_owned)
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
            })
            .unwrap_or_else(|| "unknown".into());
        let title = obj.get("title").and_then(Value::as_str).unwrap_or("");
        let body_txt = obj
            .get("description")
            .or_else(|| obj.get("body"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let url = obj
            .get("html_url")
            .or_else(|| obj.get("url"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let action = payload.get("action").and_then(Value::as_str).unwrap_or("");
        let merged =
            obj.get("merged").and_then(Value::as_bool).unwrap_or(false) || action == "merged";
        let status = if merged {
            "merged"
        } else if action == "closed" {
            "closed"
        } else {
            "open"
        };

        let combined = format!("{title}\n{body_txt}");
        for mention in extract_ticket_refs(&combined) {
            if let Ok(ticket) = resolve_ticket(&state, &mention.key).await {
                let _ = upsert_dev_link(
                    &state,
                    &ticket,
                    provider,
                    kind,
                    &ext_id,
                    &repo,
                    title,
                    url,
                    status,
                    &json!({ "action": action }),
                )
                .await;
                linked_tickets.push(ticket.key_text.clone());
                if merged && mention.closes {
                    transition_ticket_category(&state, &ticket, "completed", "webhook:git").await;
                    transitioned.push(ticket.key_text);
                } else if matches!(action, "opened" | "reopened" | "ready_for_review") {
                    transition_ticket_category(&state, &ticket, "started", "webhook:git").await;
                }
            }
        }
    }

    Ok(Json(json!({
        "ok": true,
        "linked_tickets": linked_tickets,
        "transitioned": transitioned,
    })))
}

/// Inbound Cast CI webhook linking build runs to tickets and auto-triaging default-branch failures.
pub async fn webhook_cast(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    verify_webhook_sig(
        state.cast_webhook_secret.as_deref().map(|s| s.as_str()),
        &headers,
        &body,
        &["x-cast-signature-256", "x-hub-signature-256"],
    )?;
    state
        .metrics
        .webhooks_received_total
        .fetch_add(1, Ordering::Relaxed);

    let payload: Value = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("invalid cast webhook json: {e}")))?;

    let event = payload
        .get("event")
        .and_then(Value::as_str)
        .or_else(|| headers.get("x-cast-event").and_then(|v| v.to_str().ok()))
        .unwrap_or("run.updated");
    let repo = payload
        .get("repo")
        .or_else(|| payload.pointer("/run/repo"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let run_id = payload
        .get("run_id")
        .or_else(|| payload.pointer("/run/id"))
        .and_then(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| Uuid::now_v7().to_string());
    let sha = payload
        .get("commit_sha")
        .or_else(|| payload.pointer("/run/commit_sha"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let git_ref = payload
        .get("ref")
        .or_else(|| payload.pointer("/run/ref"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let status = payload
        .get("status")
        .or_else(|| payload.pointer("/run/status"))
        .and_then(Value::as_str)
        .unwrap_or(if event.contains("failed") {
            "failed"
        } else if event.contains("succeeded") {
            "succeeded"
        } else {
            "running"
        });
    let run_url = payload.get("url").and_then(Value::as_str).unwrap_or("");
    let attr = payload
        .get("attr")
        .or_else(|| payload.pointer("/run/attr"))
        .and_then(Value::as_str);

    let mut matched_tickets: Vec<TicketRow> = Vec::new();
    if !sha.is_empty() {
        let by_sha: Vec<TicketRow> = sqlx::query_as(
            "SELECT DISTINCT t.* FROM tickets t JOIN dev_links dl ON dl.ticket_id = t.id WHERE dl.external_id = ?",
        )
        .bind(sha)
        .fetch_all(&state.pool)
        .await?;
        matched_tickets.extend(by_sha);
    }
    for mention in extract_ticket_refs(git_ref) {
        if let Ok(t) = resolve_ticket(&state, &mention.key).await
            && !matched_tickets.iter().any(|x| x.id == t.id)
        {
            matched_tickets.push(t);
        }
    }

    let title = format!("Cast run #{run_id} ({status})");
    for ticket in &matched_tickets {
        let _ = upsert_dev_link(
            &state,
            ticket,
            "cast",
            "ci_run",
            &run_id,
            repo,
            &title,
            run_url,
            status,
            &json!({ "event": event, "sha": sha, "ref": git_ref }),
        )
        .await;
        let _ = evaluate_rules(
            &state.pool,
            "webhook.cast",
            ticket,
            &AutomationContext {
                repo: Some(repo.to_owned()),
                branch: Some(git_ref.to_owned()),
                ci_status: Some(status.to_owned()),
            },
            0,
        )
        .await;
    }

    // Auto-triage default branch failures when a project binds this repository.
    let mut created_incident: Option<String> = None;
    let is_default_ref =
        git_ref.ends_with("/main") || git_ref == "main" || git_ref == "refs/heads/main";
    if status == "failed" && is_default_ref && !repo.is_empty() {
        let proj: Option<Project> = sqlx::query_as(
            "SELECT * FROM projects WHERE lower(repo_binding) = ? AND archived_at IS NULL LIMIT 1",
        )
        .bind(repo.to_ascii_lowercase())
        .fetch_optional(&state.pool)
        .await?;
        if let Some(project) = proj {
            let triage_ws: Option<WorkflowState> = sqlx::query_as(
                "SELECT * FROM workflow_states WHERE project_id = ? AND category = 'triage' ORDER BY position ASC LIMIT 1",
            )
            .bind(&project.id)
            .fetch_optional(&state.pool)
            .await?;
            if let Some(ws) = triage_ws {
                let now = now_iso();
                let mut tx = state.pool.begin().await?;
                let next_num: i64 = sqlx::query_scalar(
                    "UPDATE projects SET next_issue_number = next_issue_number + 1, updated_at = ? WHERE id = ? RETURNING next_issue_number - 1",
                )
                .bind(&now)
                .bind(&project.id)
                .fetch_one(&mut *tx)
                .await?;
                let key_text = format!("{}-{next_num}", project.key);
                let tid = Uuid::now_v7().to_string();
                let inc_title = format!("CI failure on {repo} ({git_ref}) — run #{run_id}");
                let inc_body = format!(
                    "Automated triage ticket filed from Cast CI webhook.\n\n- **Repository:** `{repo}`\n- **Ref:** `{git_ref}`\n- **Commit:** `{sha}`\n- **Run:** `{run_id}`\n"
                );
                sqlx::query(
                    concat!(
                        "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, description_md, ",
                        "state_id, priority, reporter, board_rank, created_at, updated_at) ",
                        "VALUES (?, ?, ?, ?, ?, 'incident', ?, ?, ?, 'high', 'webhook:cast', ?, ?, ?)"
                    ),
                )
                .bind(&tid)
                .bind(&project.id)
                .bind(&project.key)
                .bind(next_num)
                .bind(&key_text)
                .bind(&inc_title)
                .bind(&inc_body)
                .bind(&ws.id)
                .bind(rank_between(None, None))
                .bind(&now)
                .bind(&now)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                if let Ok(new_t) = resolve_ticket(&state, &tid).await {
                    let _ = upsert_dev_link(
                        &state,
                        &new_t,
                        "cast",
                        "ci_run",
                        &run_id,
                        repo,
                        &title,
                        run_url,
                        status,
                        &json!({ "event": event, "sha": sha, "ref": git_ref }),
                    )
                    .await;
                }
                created_incident = Some(key_text);
            }
        }
    }

    let updated_checks = crate::server::checks::update_cast_checks_for_repo(
        &state, repo, attr, status, &run_id, run_url,
    )
    .await;

    Ok(Json(json!({
        "ok": true,
        "linked_count": matched_tickets.len(),
        "created_incident": created_incident,
        "updated_checks": updated_checks,
    })))
}

// --- Veco Radicle issue import (protocol-only HTTP) ---

#[derive(Deserialize)]
pub struct ImportVecoIssueBody {
    pub project: String,
    pub repo: String,
    pub issue_id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description_md: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
}

pub async fn import_veco_issue(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ImportVecoIssueBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &body.project).await?;
    principal.require_project_write(&project.key)?;

    let mut title = body.title.clone().unwrap_or_default();
    let mut description = body.description_md.clone().unwrap_or_default();
    let mut issue_url = body.url.clone().unwrap_or_default();

    if title.is_empty()
        && let Some(ref veco_cfg) = state.config.integrations.veco
    {
        let base = veco_cfg.url.trim_end_matches('/');
        let api_url = format!(
            "{base}/api/v1/repos/{}/issues/{}",
            body.repo.trim_matches('/'),
            body.issue_id.trim()
        );
        let mut req = state.http.get(&api_url);
        if let Ok(Some(tok)) = veco_cfg.load_token("veco") {
            req = req.bearer_auth(tok.as_str());
        }
        if let Ok(resp) = req.send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
        {
            if let Some(t) = val.get("title").and_then(Value::as_str) {
                title = t.to_owned();
            }
            if let Some(d) = val
                .get("description")
                .or_else(|| val.get("body"))
                .and_then(Value::as_str)
            {
                description = d.to_owned();
            }
            if issue_url.is_empty() {
                issue_url = format!(
                    "{base}/{}/issues/{}",
                    body.repo.trim_matches('/'),
                    body.issue_id.trim()
                );
            }
        }
    }
    if title.is_empty() {
        title = format!("{}#{}", body.repo, body.issue_id);
    }

    let ws: WorkflowState = sqlx::query_as(
        "SELECT * FROM workflow_states WHERE project_id = ? ORDER BY is_default DESC, position ASC LIMIT 1",
    )
    .bind(&project.id)
    .fetch_one(&state.pool)
    .await?;

    let now = now_iso();
    let mut tx = state.pool.begin().await?;
    let next_num: i64 = sqlx::query_scalar(
        "UPDATE projects SET next_issue_number = next_issue_number + 1, updated_at = ? WHERE id = ? RETURNING next_issue_number - 1",
    )
    .bind(&now)
    .bind(&project.id)
    .fetch_one(&mut *tx)
    .await?;
    let key_text = format!("{}-{next_num}", project.key);
    let tid = Uuid::now_v7().to_string();
    sqlx::query(
        concat!(
            "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, description_md, ",
            "state_id, priority, reporter, board_rank, created_at, updated_at) ",
            "VALUES (?, ?, ?, ?, ?, 'task', ?, ?, ?, 'medium', ?, ?, ?, ?)"
        ),
    )
    .bind(&tid)
    .bind(&project.id)
    .bind(&project.key)
    .bind(next_num)
    .bind(&key_text)
    .bind(&title)
    .bind(&description)
    .bind(&ws.id)
    .bind(&principal.sub)
    .bind(rank_between(None, None))
    .bind(&now)
    .bind(&now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let ticket = resolve_ticket(&state, &tid).await?;
    let link = upsert_dev_link(
        &state,
        &ticket,
        "veco",
        "radicle_issue",
        body.issue_id.trim(),
        body.repo.trim(),
        &title,
        &issue_url,
        "open",
        &json!({ "authoritative": "veco" }),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "ticket_key": key_text, "dev_link": link })),
    ))
}

// --- Bank release versions lookup (protocol-only HTTP) ---

#[derive(Deserialize)]
pub struct BankVersionsQuery {
    pub cache: String,
    pub repo: String,
}

pub async fn bank_versions(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<BankVersionsQuery>,
) -> ApiResult<Json<Value>> {
    let _principal = state.authenticate(&headers, Some(peer)).await?;
    let bank_cfg = state
        .config
        .integrations
        .bank
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("bank integration is not configured".into()))?;
    let base = bank_cfg.url.trim_end_matches('/');
    let url = format!(
        "{base}/api/v1/caches/{}/releases/{}/versions",
        q.cache.trim(),
        q.repo.trim_matches('/')
    );
    let mut req = state.http.get(&url);
    if let Ok(Some(tok)) = bank_cfg.load_token("bank") {
        req = req.bearer_auth(tok.as_str());
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ApiError::Unavailable(format!("bank lookup failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::Unavailable(format!(
            "bank returned HTTP {}",
            resp.status()
        )));
    }
    let val: Value = resp
        .json()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(Json(val))
}

#[derive(Deserialize)]
pub struct GitReposQuery {
    #[serde(default = "default_veco_provider")]
    pub provider: String,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub q: String,
}

fn default_veco_provider() -> String {
    "veco".into()
}

fn normalize_forge_repos(provider: &str, base: &str, raw: Value) -> Vec<Value> {
    if provider == "veco" {
        return normalize_veco_repo_list(base, raw);
    }
    let arr = raw
        .as_array()
        .cloned()
        .or_else(|| raw.get("items").and_then(Value::as_array).cloned())
        .unwrap_or_default();
    arr.into_iter()
        .filter_map(|item| {
            let full_name = item
                .get("full_name")
                .or_else(|| item.get("path_with_namespace"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())?
                .to_owned();
            let clone_url = item
                .get("clone_url")
                .or_else(|| item.get("http_url_to_repo"))
                .or_else(|| item.get("html_url"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("{base}/{full_name}.git"));
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_else(|| full_name.rsplit('/').next().unwrap_or(&full_name));
            let owner = full_name.split('/').next().unwrap_or("");
            Some(json!({
                "provider": provider,
                "full_name": full_name,
                "owner": owner,
                "name": name,
                "clone_url": clone_url,
                "default_branch": item.get("default_branch").and_then(Value::as_str).unwrap_or("main"),
                "description": item.get("description").and_then(Value::as_str).unwrap_or(""),
                "private": item.get("private").and_then(Value::as_bool).unwrap_or(false),
            }))
        })
        .collect()
}

async fn fetch_repos_for_provider(
    http: &reqwest::Client,
    provider: &str,
    base: &str,
    token: Option<&str>,
) -> ApiResult<Vec<Value>> {
    let base_clean = base.trim().trim_end_matches('/');
    let url = match provider {
        "veco" => format!("{base_clean}/api/v1/veco/repos"),
        "github" => {
            if base_clean.contains("api.github.com") {
                format!("{base_clean}/user/repos?per_page=100&sort=updated")
            } else {
                "https://api.github.com/user/repos?per_page=100&sort=updated".to_owned()
            }
        }
        "gitlab" => format!("{base_clean}/api/v4/projects?membership=true&per_page=100"),
        "gitea" => format!("{base_clean}/api/v1/user/repos?limit=100"),
        _ => return Ok(Vec::new()),
    };
    let mut req = http.get(&url).header("user-agent", "servworks-desk");
    if let Some(tok) = token.map(str::trim).filter(|t| !t.is_empty()) {
        req = match provider {
            "gitlab" => req.header("PRIVATE-TOKEN", tok),
            "gitea" => req.header("Authorization", format!("token {tok}")),
            _ => req.bearer_auth(tok),
        };
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ApiError::Unavailable(format!("{provider} repo discovery failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::Unavailable(format!(
            "{provider} returned HTTP {}",
            resp.status()
        )));
    }
    let raw: Value = resp
        .json()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(normalize_forge_repos(provider, base_clean, raw))
}

/// Lists available Git repositories from configured forges or saved Git accounts.
pub async fn list_git_repos(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<GitReposQuery>,
) -> ApiResult<Json<Value>> {
    let _principal = state.authenticate(&headers, Some(peer)).await?;
    let mut provider = q.provider.trim().to_ascii_lowercase();

    let account: Option<GitAccountRow> = if let Some(ref aid) = q.account_id
        && !aid.trim().is_empty()
    {
        sqlx::query_as("SELECT * FROM git_accounts WHERE id = ?")
            .bind(aid.trim())
            .fetch_optional(&state.pool)
            .await?
    } else {
        sqlx::query_as(
            "SELECT * FROM git_accounts WHERE provider = ? ORDER BY updated_at DESC LIMIT 1",
        )
        .bind(&provider)
        .fetch_optional(&state.pool)
        .await?
    };

    let server_has_ssh =
        resolve_server_ssh_key(&state.config.integrations, Some(&provider)).is_some();

    let (base, token_owned, auth_configured): (String, Option<String>, bool) =
        if let Some(acct) = account {
            provider = acct.provider.clone();
            let has_tok = !acct.token.trim().is_empty();
            let has_ssh = !acct.ssh_private_key.trim().is_empty();
            (
                acct.base_url,
                if has_tok { Some(acct.token) } else { None },
                has_tok || has_ssh || server_has_ssh,
            )
        } else if provider == "veco" {
            let Some(veco_cfg) = state.config.integrations.veco.as_ref() else {
                return Ok(Json(json!({
                    "provider": "veco",
                    "configured": false,
                    "auth_configured": server_has_ssh,
                    "repos": [],
                })));
            };
            let tok = veco_cfg
                .load_token("veco")
                .ok()
                .flatten()
                .map(|z| z.as_str().trim().to_owned())
                .filter(|s| !s.is_empty());
            let has_tok = tok.is_some();
            (veco_cfg.url.clone(), tok, has_tok || server_has_ssh)
        } else {
            return Ok(Json(json!({
                "provider": provider,
                "configured": false,
                "auth_configured": server_has_ssh,
                "repos": [],
            })));
        };

    let mut repos =
        fetch_repos_for_provider(&state.http, &provider, &base, token_owned.as_deref()).await?;
    let needle = q.q.trim().to_ascii_lowercase();
    if !needle.is_empty() {
        repos.retain(|r| {
            r["full_name"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains(&needle)
                || r["description"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&needle)
        });
    }
    Ok(Json(json!({
        "provider": provider,
        "configured": true,
        "auth_configured": auth_configured,
        "base_url": base.trim().trim_end_matches('/'),
        "repos": repos,
    })))
}

// --- Server SSH Deploy Key & Git Accounts (token and/or SSH credentials) ---

pub async fn get_server_ssh_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let _principal = state.authenticate(&headers, Some(peer)).await?;
    let Some((path, ssh_user, ssh_port)) = resolve_server_ssh_key(&state.config.integrations, None)
    else {
        return Ok(Json(json!({
            "configured": false,
            "public_key": "",
            "fingerprint": "",
            "ssh_user": "git",
            "ssh_port": Value::Null,
        })));
    };
    let (public_key, fingerprint) = inspect_ssh_key_file(&path)
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(json!({
        "configured": true,
        "public_key": public_key,
        "fingerprint": fingerprint,
        "ssh_user": ssh_user,
        "ssh_port": ssh_port,
    })))
}

pub async fn list_git_accounts(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<GitAccountView>>> {
    let _principal = state.authenticate(&headers, Some(peer)).await?;
    let rows: Vec<GitAccountRow> =
        sqlx::query_as("SELECT * FROM git_accounts ORDER BY provider ASC, name ASC")
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(rows.into_iter().map(GitAccountView::from).collect()))
}

#[derive(Deserialize)]
pub struct CreateGitAccountBody {
    pub name: String,
    #[serde(default = "default_veco_provider")]
    pub provider: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub auth_mode: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub ssh_private_key: String,
    #[serde(default)]
    pub generate_ssh_key: bool,
    #[serde(default)]
    pub ssh_port: Option<u16>,
}

pub async fn create_git_account(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateGitAccountBody>,
) -> ApiResult<(StatusCode, Json<GitAccountView>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    principal.require_admin()?;
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("account name is required".into()));
    }
    let provider =
        validate_git_provider(&body.provider).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let auth_mode = validate_auth_mode(if body.auth_mode.trim().is_empty() {
        if body.generate_ssh_key || !body.ssh_private_key.trim().is_empty() {
            if body.token.trim().is_empty() {
                "ssh"
            } else {
                "both"
            }
        } else {
            "token"
        }
    } else {
        &body.auth_mode
    })
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let default_base = match provider.as_str() {
        "veco" => state
            .config
            .integrations
            .veco
            .as_ref()
            .map(|v| v.url.clone())
            .unwrap_or_else(|| "https://veco.bresilla.com".into()),
        "github" => "https://github.com".into(),
        "gitlab" => "https://gitlab.com".into(),
        _ => String::new(),
    };
    let base_url = body
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or(default_base);
    if base_url.is_empty() {
        return Err(ApiError::BadRequest("base_url is required".into()));
    }
    let parsed = url::Url::parse(&base_url)
        .map_err(|e| ApiError::BadRequest(format!("invalid base_url: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::BadRequest(
            "base_url must use http or https".into(),
        ));
    }

    let (ssh_private_key, ssh_public_key) = if matches!(auth_mode.as_str(), "ssh" | "both") {
        let raw_key = body.ssh_private_key.trim();
        if raw_key.is_empty() || body.generate_ssh_key {
            let comment = format!("desk:{name}");
            generate_ed25519_keypair(&comment)
                .await
                .map_err(ApiError::Internal)?
        } else {
            let pub_k = derive_ssh_public_key(raw_key)
                .await
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            (raw_key.to_owned(), pub_k)
        }
    } else {
        (String::new(), String::new())
    };

    let token = if matches!(auth_mode.as_str(), "token" | "both") {
        body.token.trim().to_owned()
    } else {
        String::new()
    };

    let now = now_iso();
    let row = GitAccountRow {
        id: Uuid::now_v7().to_string(),
        name: name.to_owned(),
        provider,
        base_url: base_url.trim_end_matches('/').to_owned(),
        username: body.username.trim().to_owned(),
        token,
        auth_mode,
        ssh_private_key,
        ssh_public_key,
        ssh_port: body.ssh_port.map(i64::from),
        created_by: principal.sub,
        created_at: now.clone(),
        updated_at: now,
    };
    sqlx::query(concat!(
        "INSERT INTO git_accounts ",
        "(id, name, provider, base_url, username, token, auth_mode, ssh_private_key, ssh_public_key, ssh_port, created_by, created_at, updated_at) ",
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ))
    .bind(&row.id)
    .bind(&row.name)
    .bind(&row.provider)
    .bind(&row.base_url)
    .bind(&row.username)
    .bind(&row.token)
    .bind(&row.auth_mode)
    .bind(&row.ssh_private_key)
    .bind(&row.ssh_public_key)
    .bind(row.ssh_port)
    .bind(&row.created_by)
    .bind(&row.created_at)
    .bind(&row.updated_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(GitAccountView::from(row))))
}

pub async fn delete_git_account(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    principal.require_admin()?;
    let _ = sqlx::query("UPDATE projects SET git_account_id = NULL WHERE git_account_id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await;
    sqlx::query("DELETE FROM git_accounts WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": id })))
}

pub async fn test_git_account(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    principal.require_admin()?;
    let acct: GitAccountRow = sqlx::query_as("SELECT * FROM git_accounts WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("git account not found".into()))?;

    let mut repo_count: Option<usize> = None;
    let mut ssh_ok: Option<bool> = None;
    let mut ssh_message: Option<String> = None;

    if !acct.token.trim().is_empty() || acct.auth_mode == "token" {
        let repos = fetch_repos_for_provider(
            &state.http,
            &acct.provider,
            &acct.base_url,
            if acct.token.trim().is_empty() {
                None
            } else {
                Some(acct.token.as_str())
            },
        )
        .await?;
        repo_count = Some(repos.len());
    }

    if !acct.ssh_private_key.trim().is_empty() {
        let ssh_user = if acct.username.trim().is_empty() {
            "git"
        } else {
            acct.username.trim()
        };
        let ssh_port = acct
            .ssh_port
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0);
        let msg = test_ssh_connection(
            &state.config.storage.local_dir,
            &acct.base_url,
            ssh_user,
            ssh_port,
            &SshKeySource::InlinePem(acct.ssh_private_key.clone()),
        )
        .await
        .map_err(|e| ApiError::Unavailable(e.to_string()))?;
        ssh_ok = Some(true);
        ssh_message = Some(msg);
    }

    Ok(Json(json!({
        "ok": true,
        "provider": acct.provider,
        "auth_mode": acct.auth_mode,
        "base_url": acct.base_url,
        "repo_count": repo_count,
        "ssh_ok": ssh_ok,
        "ssh_message": ssh_message,
    })))
}

// --- Outbound webhooks management ---

pub async fn list_outbound_webhooks(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<OutboundWebhook>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    principal.require_admin()?;
    let rows = sqlx::query_as("SELECT * FROM webhooks_out ORDER BY created_at DESC")
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateOutboundWebhookBody {
    pub project_key: Option<String>,
    pub url: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default = "default_all_events")]
    pub events: Vec<String>,
}

fn default_all_events() -> Vec<String> {
    vec!["*".into()]
}

pub async fn create_outbound_webhook(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateOutboundWebhookBody>,
) -> ApiResult<(StatusCode, Json<OutboundWebhook>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project_id = if let Some(ref k) = body.project_key {
        let p = resolve_project(&state, k).await?;
        principal.require_project_admin(&p.key)?;
        Some(p.id)
    } else {
        principal.require_admin()?;
        None
    };
    let parsed = url::Url::parse(body.url.trim())
        .map_err(|e| ApiError::BadRequest(format!("invalid webhook url: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::BadRequest(
            "webhook url must be http or https".into(),
        ));
    }
    let hook = OutboundWebhook {
        id: Uuid::now_v7().to_string(),
        project_id,
        url: body.url.trim().to_owned(),
        secret: body.secret,
        events_json: serde_json::to_string(&body.events).unwrap_or_else(|_| "[\"*\"]".into()),
        enabled: 1,
        created_at: now_iso(),
    };
    sqlx::query(
        "INSERT INTO webhooks_out (id, project_id, url, secret, events_json, enabled, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
    )
    .bind(&hook.id)
    .bind(&hook.project_id)
    .bind(&hook.url)
    .bind(&hook.secret)
    .bind(&hook.events_json)
    .bind(&hook.created_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(hook)))
}

pub async fn delete_outbound_webhook(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    principal.require_admin()?;
    sqlx::query("DELETE FROM webhooks_out WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": id })))
}
