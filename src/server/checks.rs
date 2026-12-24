use std::net::SocketAddr;

use axum::{
    Json,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, SqlitePool};
use uuid::Uuid;

use crate::{
    db::models::VerificationCheck,
    domain::workflow::{validate_check_kind, validate_check_status},
    error::{ApiError, ApiResult},
    server::{
        projects::resolve_project,
        state::{AppState, now_iso},
        tickets::resolve_ticket,
    },
};

#[derive(FromRow)]
struct CastCheckCandidate {
    #[sqlx(flatten)]
    check: VerificationCheck,
    project_key: String,
    repo_binding: Option<String>,
    ticket_key: String,
}

async fn evaluate_artifact_checks_single(
    pool: &SqlitePool,
    target_ticket_id: &str,
    is_plan: bool,
) -> Result<(), sqlx::Error> {
    let checks: Vec<VerificationCheck> = sqlx::query_as(
        "SELECT * FROM verification_checks WHERE ticket_id = ? AND kind = 'artifact_present'",
    )
    .bind(target_ticket_id)
    .fetch_all(pool)
    .await?;

    if checks.is_empty() {
        return Ok(());
    }

    let now = now_iso();
    for check in checks {
        let cfg: Value = serde_json::from_str(&check.config_json).unwrap_or(Value::Null);
        let Some(artifact_kind) = cfg
            .get("artifact_kind")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
        else {
            continue;
        };

        let found_id: Option<String> = if is_plan {
            sqlx::query_scalar(concat!(
                "SELECT id FROM attachments ",
                "WHERE state = 'active' AND kind = ? ",
                "AND (ticket_id = ? OR plan_id = ? OR ticket_id IN (SELECT id FROM tickets WHERE plan_id = ?)) ",
                "ORDER BY created_at DESC LIMIT 1"
            ))
            .bind(&artifact_kind)
            .bind(target_ticket_id)
            .bind(target_ticket_id)
            .bind(target_ticket_id)
            .fetch_optional(pool)
            .await?
        } else {
            sqlx::query_scalar(concat!(
                "SELECT id FROM attachments ",
                "WHERE state = 'active' AND kind = ? AND ticket_id = ? ",
                "ORDER BY created_at DESC LIMIT 1"
            ))
            .bind(&artifact_kind)
            .bind(target_ticket_id)
            .fetch_optional(pool)
            .await?
        };

        if let Some(artifact_id) = found_id {
            if check.status != "pass"
                || check.last_artifact_id.as_deref() != Some(artifact_id.as_str())
                || check.last_run_at.is_none()
            {
                sqlx::query(concat!(
                    "UPDATE verification_checks ",
                    "SET status = 'pass', last_artifact_id = ?, last_run_at = ?, updated_at = ? ",
                    "WHERE id = ?"
                ))
                .bind(&artifact_id)
                .bind(&now)
                .bind(&now)
                .bind(&check.id)
                .execute(pool)
                .await?;
            }
        } else if check.status != "pending" || check.last_artifact_id.is_some() {
            sqlx::query(concat!(
                "UPDATE verification_checks ",
                "SET status = 'pending', last_artifact_id = NULL, updated_at = ? ",
                "WHERE id = ?"
            ))
            .bind(&now)
            .bind(&check.id)
            .execute(pool)
            .await?;
        }
    }

    Ok(())
}

/// Evaluates `artifact_present` checks on the ticket and its parent plan if linked.
pub async fn evaluate_artifact_checks_for_ticket(
    pool: &SqlitePool,
    ticket_id: &str,
) -> Result<(), sqlx::Error> {
    let ticket_meta: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT kind, plan_id FROM tickets WHERE id = ?")
            .bind(ticket_id)
            .fetch_optional(pool)
            .await?;

    let Some((kind, plan_id)) = ticket_meta else {
        return Ok(());
    };

    evaluate_artifact_checks_single(pool, ticket_id, kind == "plan").await?;
    if let Some(pid) = plan_id
        && pid != ticket_id
    {
        evaluate_artifact_checks_single(pool, &pid, true).await?;
    }
    Ok(())
}

/// Enforces that all required verification checks on a ticket have passed.
pub async fn ensure_required_checks_passed(pool: &SqlitePool, ticket_id: &str) -> ApiResult<()> {
    evaluate_artifact_checks_for_ticket(pool, ticket_id).await?;
    let keys: Vec<String> = sqlx::query_scalar(concat!(
        "SELECT check_key FROM verification_checks ",
        "WHERE ticket_id = ? AND required != 0 AND status != 'pass' ",
        "ORDER BY check_key ASC"
    ))
    .bind(ticket_id)
    .fetch_all(pool)
    .await?;

    if !keys.is_empty() {
        return Err(ApiError::Conflict(format!(
            "cannot close ticket: required verification checks have not passed: {}",
            keys.join(", ")
        )));
    }
    Ok(())
}

/// Inserts or updates a verification check by `(ticket_id, check_key)`.
#[allow(clippy::too_many_arguments)]
pub async fn upsert_check(
    pool: &SqlitePool,
    project_id: &str,
    ticket_id: &str,
    check_key: &str,
    kind: &str,
    label: &str,
    config_json: &str,
    required: bool,
) -> ApiResult<VerificationCheck> {
    let key = check_key.trim();
    if key.is_empty() {
        return Err(ApiError::BadRequest("check_key cannot be empty".into()));
    }
    let kind = validate_check_kind(kind).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let label = if label.trim().is_empty() {
        key.to_owned()
    } else {
        label.trim().to_owned()
    };
    let raw_config = if config_json.trim().is_empty() {
        "{}"
    } else {
        config_json.trim()
    };
    let parsed_config: Value = serde_json::from_str(raw_config)
        .map_err(|e| ApiError::BadRequest(format!("invalid check config json: {e}")))?;
    let normalized_config = parsed_config.to_string();

    let req_int: i64 = if required { 1 } else { 0 };
    let now = now_iso();

    let existing: Option<VerificationCheck> =
        sqlx::query_as("SELECT * FROM verification_checks WHERE ticket_id = ? AND check_key = ?")
            .bind(ticket_id)
            .bind(key)
            .fetch_optional(pool)
            .await?;

    let check_id = if let Some(existing) = existing {
        let existing_config = serde_json::from_str::<Value>(&existing.config_json).ok();
        let definition_changed =
            existing.kind != kind || existing_config.as_ref() != Some(&parsed_config);
        if definition_changed {
            sqlx::query(concat!(
                "UPDATE verification_checks ",
                "SET kind = ?, label = ?, config_json = ?, required = ?, ",
                "status = 'pending', last_run_at = NULL, last_actor = NULL, ",
                "last_output_summary = NULL, last_artifact_id = NULL, updated_at = ? ",
                "WHERE id = ?"
            ))
            .bind(&kind)
            .bind(&label)
            .bind(&normalized_config)
            .bind(req_int)
            .bind(&now)
            .bind(&existing.id)
            .execute(pool)
            .await?;
        } else {
            sqlx::query(
                "UPDATE verification_checks SET label = ?, required = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&label)
            .bind(req_int)
            .bind(&now)
            .bind(&existing.id)
            .execute(pool)
            .await?;
        }
        existing.id
    } else {
        let id = Uuid::now_v7().to_string();
        sqlx::query(concat!(
            "INSERT INTO verification_checks ",
            "(id, project_id, ticket_id, check_key, kind, label, config_json, required, status, created_at, updated_at) ",
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)"
        ))
        .bind(&id)
        .bind(project_id)
        .bind(ticket_id)
        .bind(key)
        .bind(&kind)
        .bind(&label)
        .bind(&normalized_config)
        .bind(req_int)
        .bind(&now)
        .bind(&now)
        .execute(pool)
        .await?;
        id
    };

    if kind == "artifact_present" {
        evaluate_artifact_checks_for_ticket(pool, ticket_id).await?;
    }

    let check: VerificationCheck = sqlx::query_as("SELECT * FROM verification_checks WHERE id = ?")
        .bind(&check_id)
        .fetch_one(pool)
        .await?;
    Ok(check)
}

/// Updates matching `cast_ci` verification checks from an inbound Cast CI webhook.
pub async fn update_cast_checks_for_repo(
    state: &AppState,
    repo: &str,
    attr: Option<&str>,
    cast_status: &str,
    run_id: &str,
    run_url: &str,
) -> usize {
    let repo = repo.trim();
    if repo.is_empty() {
        return 0;
    }

    let mapped_status = match cast_status.trim().to_ascii_lowercase().as_str() {
        "succeeded" | "success" | "passed" => "pass",
        "failed" | "error" | "canceled" => "fail",
        "running" | "queued" | "pending" => "running",
        _ => return 0,
    };

    let candidates: Vec<CastCheckCandidate> = sqlx::query_as(concat!(
        "SELECT vc.*, p.key AS project_key, p.repo_binding, t.key_text AS ticket_key ",
        "FROM verification_checks vc ",
        "JOIN projects p ON p.id = vc.project_id ",
        "JOIN tickets t ON t.id = vc.ticket_id ",
        "WHERE vc.kind = 'cast_ci' AND p.archived_at IS NULL AND t.archived_at IS NULL"
    ))
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let mut updated_count = 0usize;
    let summary = format!("Cast run #{run_id} ({cast_status}) {run_url}");
    let now = now_iso();

    for row in candidates {
        let cfg: Value = serde_json::from_str(&row.check.config_json).unwrap_or(Value::Null);
        let cfg_repo = cfg
            .get("cast_repo")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let cfg_attr = cfg
            .get("cast_attr")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let repo_matches = match cfg_repo {
            Some(cr) => cr.eq_ignore_ascii_case(repo),
            None => row
                .repo_binding
                .as_deref()
                .map(str::trim)
                .is_some_and(|rb| rb.eq_ignore_ascii_case(repo)),
        };
        if !repo_matches {
            continue;
        }

        if let Some(expected_attr) = cfg_attr {
            let attr_matches = attr
                .map(str::trim)
                .is_some_and(|incoming| incoming == expected_attr);
            if !attr_matches {
                continue;
            }
        }

        if sqlx::query(concat!(
            "UPDATE verification_checks ",
            "SET status = ?, last_run_at = ?, last_actor = 'webhook:cast', last_output_summary = ?, updated_at = ? ",
            "WHERE id = ?"
        ))
        .bind(mapped_status)
        .bind(&now)
        .bind(&summary)
        .bind(&now)
        .bind(&row.check.id)
        .execute(&state.pool)
        .await
        .is_ok()
        {
            let mut updated = row.check;
            updated.status = mapped_status.to_owned();
            updated.last_run_at = Some(now.clone());
            updated.last_actor = Some("webhook:cast".to_owned());
            updated.last_output_summary = Some(summary.clone());
            updated.updated_at = now.clone();
            state.emit_and_dispatch(
                "check.updated",
                Some(updated.project_id.clone()),
                Some(row.project_key),
                Some(row.ticket_key),
                "webhook:cast",
                json!({ "check": updated }),
            );
            updated_count += 1;
        }
    }

    updated_count
}

// --- HTTP handlers ---

pub async fn list_checks(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<VerificationCheck>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    let project = resolve_project(&state, &ticket.project_id).await?;
    let eff = principal
        .effective_project_perm(&state.pool, &project)
        .await;
    if !eff.read {
        return Err(ApiError::Forbidden(format!(
            "missing read permission for project {}",
            project.key
        )));
    }
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    evaluate_artifact_checks_for_ticket(&state.pool, &ticket.id).await?;
    let rows: Vec<VerificationCheck> = sqlx::query_as(
        "SELECT * FROM verification_checks WHERE ticket_id = ? ORDER BY created_at ASC, check_key ASC",
    )
    .bind(&ticket.id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateCheckBody {
    pub check_key: String,
    pub kind: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub config: Option<Value>,
    #[serde(default)]
    pub required: Option<bool>,
}

pub async fn create_check(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateCheckBody>,
) -> ApiResult<(StatusCode, Json<VerificationCheck>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    let project = resolve_project(&state, &ticket.project_id).await?;
    let eff = principal
        .effective_project_perm(&state.pool, &project)
        .await;
    if !eff.write {
        return Err(ApiError::Forbidden(format!(
            "missing write permission for project {}",
            project.key
        )));
    }
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let kind = validate_check_kind(&body.kind).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let config_json = body
        .config
        .filter(|v| !v.is_null())
        .map(|v| v.to_string())
        .unwrap_or_else(|| "{}".to_owned());
    let required = body.required.unwrap_or(true);

    let check = upsert_check(
        &state.pool,
        &ticket.project_id,
        &ticket.id,
        &body.check_key,
        &kind,
        &body.label,
        &config_json,
        required,
    )
    .await?;

    state.emit_and_dispatch(
        "check.updated",
        Some(ticket.project_id),
        Some(ticket.project_key),
        Some(ticket.key_text),
        &principal.sub,
        json!({ "check": check }),
    );
    Ok((StatusCode::CREATED, Json(check)))
}

pub async fn delete_check(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    let project = resolve_project(&state, &ticket.project_id).await?;
    let eff = principal
        .effective_project_perm(&state.pool, &project)
        .await;
    if !eff.write {
        return Err(ApiError::Forbidden(format!(
            "missing write permission for project {}",
            project.key
        )));
    }
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let affected = sqlx::query(
        "DELETE FROM verification_checks WHERE ticket_id = ? AND (id = ? OR check_key = ?)",
    )
    .bind(&ticket.id)
    .bind(&id)
    .bind(&id)
    .execute(&state.pool)
    .await?
    .rows_affected();

    if affected == 0 {
        return Err(ApiError::NotFound(format!(
            "verification check {id:?} not found"
        )));
    }

    state.emit_and_dispatch(
        "check.updated",
        Some(ticket.project_id),
        Some(ticket.project_key),
        Some(ticket.key_text),
        &principal.sub,
        json!({ "deleted": id }),
    );
    Ok(Json(json!({ "deleted": id })))
}

#[derive(Deserialize)]
pub struct ReportCheckBody {
    pub status: String,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub artifact_id: Option<String>,
}

pub async fn report_check(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, id_or_key)): Path<(String, String)>,
    Json(body): Json<ReportCheckBody>,
) -> ApiResult<Json<VerificationCheck>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    let project = resolve_project(&state, &ticket.project_id).await?;
    let eff = principal
        .effective_project_perm(&state.pool, &project)
        .await;
    if !eff.write {
        return Err(ApiError::Forbidden(format!(
            "missing write permission for project {}",
            project.key
        )));
    }
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let status =
        validate_check_status(&body.status).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let check: VerificationCheck = sqlx::query_as(
        "SELECT * FROM verification_checks WHERE ticket_id = ? AND (id = ? OR check_key = ?)",
    )
    .bind(&ticket.id)
    .bind(&id_or_key)
    .bind(&id_or_key)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::NotFound(format!("verification check {id_or_key:?} not found")))?;

    let artifact_id = body
        .artifact_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let now = now_iso();

    sqlx::query(concat!(
        "UPDATE verification_checks ",
        "SET status = ?, last_run_at = ?, last_actor = ?, last_output_summary = ?, last_artifact_id = ?, updated_at = ? ",
        "WHERE id = ?"
    ))
    .bind(&status)
    .bind(&now)
    .bind(&principal.sub)
    .bind(&body.summary)
    .bind(&artifact_id)
    .bind(&now)
    .bind(&check.id)
    .execute(&state.pool)
    .await?;

    let updated: VerificationCheck =
        sqlx::query_as("SELECT * FROM verification_checks WHERE id = ?")
            .bind(&check.id)
            .fetch_one(&state.pool)
            .await?;

    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "check.reported",
            json!({
                "check_id": updated.id,
                "check_key": updated.check_key,
                "status": updated.status,
                "summary": updated.last_output_summary,
                "artifact_id": updated.last_artifact_id,
            }),
        )
        .await;

    state.emit_and_dispatch(
        "check.updated",
        Some(ticket.project_id),
        Some(ticket.project_key),
        Some(ticket.key_text),
        &principal.sub,
        json!({ "check": updated }),
    );
    Ok(Json(updated))
}
