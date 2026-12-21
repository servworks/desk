use std::{convert::Infallible, net::SocketAddr, sync::atomic::Ordering, time::Duration};

use axum::{
    Json,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::sse::{Event, KeepAlive, Sse},
};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_stream::{StreamExt as _, wrappers::BroadcastStream};
use uuid::Uuid;

use crate::{
    db::models::{Cycle, Milestone, Notification, TicketRow, TicketSummary, WorkflowState},
    error::{ApiError, ApiResult},
    server::{
        deserialize_double_option,
        projects::resolve_project,
        state::{AppState, now_iso},
        tickets::{hydrate_summaries, resolve_ticket},
    },
};

// --- Cycles (Sprints) ---

pub async fn list_cycles(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<Value>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let cycles: Vec<Cycle> =
        sqlx::query_as("SELECT * FROM cycles WHERE project_id = ? ORDER BY number DESC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;

    let mut out = Vec::with_capacity(cycles.len());
    for c in cycles {
        let (total_count, done_count, total_pts, done_pts): (i64, i64, f64, f64) = sqlx::query_as(
            concat!(
                "SELECT COUNT(*), ",
                "COALESCE(SUM(CASE WHEN ws.category = 'completed' THEN 1 ELSE 0 END), 0), ",
                "CAST(COALESCE(SUM(COALESCE(t.estimate_points, 0.0)), 0.0) AS REAL), ",
                "CAST(COALESCE(SUM(CASE WHEN ws.category = 'completed' THEN COALESCE(t.estimate_points, 0.0) ELSE 0.0 END), 0.0) AS REAL) ",
                "FROM tickets t JOIN workflow_states ws ON ws.id = t.state_id ",
                "WHERE t.cycle_id = ? AND t.archived_at IS NULL"
            ),
        )
        .bind(&c.id)
        .fetch_one(&state.pool)
        .await?;
        out.push(json!({
            "cycle": c,
            "total_count": total_count,
            "done_count": done_count,
            "total_points": total_pts,
            "done_points": done_pts,
        }));
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct CreateCycleBody {
    pub name: String,
    #[serde(default)]
    pub goal: String,
    pub starts_at: String,
    pub ends_at: String,
    #[serde(default = "default_upcoming")]
    pub status: String,
    #[serde(default = "default_true")]
    pub auto_rollover: bool,
}

fn default_upcoming() -> String {
    "upcoming".into()
}
fn default_true() -> bool {
    true
}

pub async fn create_cycle(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateCycleBody>,
) -> ApiResult<(StatusCode, Json<Cycle>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    if !matches!(body.status.as_str(), "upcoming" | "active" | "completed") {
        return Err(ApiError::BadRequest("invalid cycle status".into()));
    }
    let next_num: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(number), 0) + 1 FROM cycles WHERE project_id = ?")
            .bind(&project.id)
            .fetch_one(&state.pool)
            .await?;
    let now = now_iso();
    let cycle = Cycle {
        id: Uuid::now_v7().to_string(),
        project_id: project.id.clone(),
        number: next_num,
        name: body.name.trim().to_owned(),
        goal: body.goal,
        starts_at: body.starts_at,
        ends_at: body.ends_at,
        status: body.status,
        auto_rollover: if body.auto_rollover { 1 } else { 0 },
        completed_points: 0.0,
        completed_count: 0,
        created_at: now.clone(),
        updated_at: now,
    };
    sqlx::query(
        concat!(
            "INSERT INTO cycles (id, project_id, number, name, goal, starts_at, ends_at, status, auto_rollover, created_at, updated_at) ",
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ),
    )
    .bind(&cycle.id)
    .bind(&cycle.project_id)
    .bind(cycle.number)
    .bind(&cycle.name)
    .bind(&cycle.goal)
    .bind(&cycle.starts_at)
    .bind(&cycle.ends_at)
    .bind(&cycle.status)
    .bind(cycle.auto_rollover)
    .bind(&cycle.created_at)
    .bind(&cycle.updated_at)
    .execute(&state.pool)
    .await?;

    state.emit_and_dispatch(
        "cycle.updated",
        Some(project.id),
        Some(project.key),
        None,
        &principal.sub,
        json!({ "cycle": cycle }),
    );
    Ok((StatusCode::CREATED, Json(cycle)))
}

#[derive(Deserialize)]
pub struct UpdateCycleBody {
    pub name: Option<String>,
    pub goal: Option<String>,
    pub starts_at: Option<String>,
    pub ends_at: Option<String>,
    pub status: Option<String>,
    pub auto_rollover: Option<bool>,
}

pub async fn update_cycle(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, cycle_id)): Path<(String, String)>,
    Json(body): Json<UpdateCycleBody>,
) -> ApiResult<Json<Cycle>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let mut cycle: Cycle = sqlx::query_as("SELECT * FROM cycles WHERE id = ? AND project_id = ?")
        .bind(&cycle_id)
        .bind(&project.id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("cycle not found".into()))?;
    if let Some(n) = body.name {
        cycle.name = n.trim().to_owned();
    }
    if let Some(g) = body.goal {
        cycle.goal = g;
    }
    if let Some(s) = body.starts_at {
        cycle.starts_at = s;
    }
    if let Some(e) = body.ends_at {
        cycle.ends_at = e;
    }
    if let Some(st) = body.status {
        if !matches!(st.as_str(), "upcoming" | "active" | "completed") {
            return Err(ApiError::BadRequest("invalid cycle status".into()));
        }
        cycle.status = st;
    }
    if let Some(ar) = body.auto_rollover {
        cycle.auto_rollover = if ar { 1 } else { 0 };
    }
    cycle.updated_at = now_iso();
    sqlx::query(
        "UPDATE cycles SET name = ?, goal = ?, starts_at = ?, ends_at = ?, status = ?, auto_rollover = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&cycle.name)
    .bind(&cycle.goal)
    .bind(&cycle.starts_at)
    .bind(&cycle.ends_at)
    .bind(&cycle.status)
    .bind(cycle.auto_rollover)
    .bind(&cycle.updated_at)
    .bind(&cycle.id)
    .execute(&state.pool)
    .await?;
    Ok(Json(cycle))
}

#[derive(Deserialize)]
pub struct RolloverBody {
    #[serde(default)]
    pub target_cycle_id: Option<String>,
}

pub async fn rollover_cycle(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, cycle_id)): Path<(String, String)>,
    Json(body): Json<RolloverBody>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let cycle: Cycle = sqlx::query_as("SELECT * FROM cycles WHERE id = ? AND project_id = ?")
        .bind(&cycle_id)
        .bind(&project.id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("cycle not found".into()))?;

    let (done_count, done_pts): (i64, f64) = sqlx::query_as(concat!(
        "SELECT COUNT(*), CAST(COALESCE(SUM(COALESCE(t.estimate_points, 0.0)), 0.0) AS REAL) ",
        "FROM tickets t JOIN workflow_states ws ON ws.id = t.state_id ",
        "WHERE t.cycle_id = ? AND ws.category = 'completed'"
    ))
    .bind(&cycle.id)
    .fetch_one(&state.pool)
    .await?;

    let now = now_iso();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE cycles SET status = 'completed', completed_count = ?, completed_points = ?, updated_at = ? WHERE id = ?",
    )
    .bind(done_count)
    .bind(done_pts)
    .bind(&now)
    .bind(&cycle.id)
    .execute(&mut *tx)
    .await?;

    let target_cycle = body.target_cycle_id.filter(|s| !s.trim().is_empty());
    let moved = sqlx::query(
        concat!(
            "UPDATE tickets SET cycle_id = ?, updated_at = ? ",
            "WHERE cycle_id = ? AND state_id IN (SELECT id FROM workflow_states WHERE category NOT IN ('completed', 'canceled'))"
        ),
    )
    .bind(&target_cycle)
    .bind(&now)
    .bind(&cycle.id)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if let Some(ref next_id) = target_cycle {
        let _ = sqlx::query("UPDATE cycles SET status = 'active', updated_at = ? WHERE id = ? AND status = 'upcoming'")
            .bind(&now)
            .bind(next_id)
            .execute(&mut *tx)
            .await;
    }
    tx.commit().await?;

    state.emit_and_dispatch(
        "cycle.updated",
        Some(project.id),
        Some(project.key),
        None,
        &principal.sub,
        json!({ "rolled_over_cycle": cycle.id, "moved_tickets": moved }),
    );
    Ok(Json(json!({
        "cycle_id": cycle.id,
        "completed_count": done_count,
        "completed_points": done_pts,
        "moved_tickets": moved,
        "target_cycle_id": target_cycle,
    })))
}

// --- Milestones & Releases ---

pub async fn list_milestones(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<Value>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows: Vec<Milestone> = sqlx::query_as(
        "SELECT * FROM milestones WHERE project_id = ? ORDER BY COALESCE(target_date, '9999-12-31') ASC",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for m in rows {
        let (total, done): (i64, i64) = sqlx::query_as(
            concat!(
                "SELECT COUNT(*), COALESCE(SUM(CASE WHEN ws.category = 'completed' THEN 1 ELSE 0 END), 0) ",
                "FROM tickets t JOIN workflow_states ws ON ws.id = t.state_id ",
                "WHERE t.milestone_id = ? AND t.archived_at IS NULL"
            ),
        )
        .bind(&m.id)
        .fetch_one(&state.pool)
        .await?;
        out.push(json!({
            "milestone": m,
            "total_tickets": total,
            "done_tickets": done,
        }));
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct CreateMilestoneBody {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub start_date: Option<String>,
    #[serde(default)]
    pub target_date: Option<String>,
    #[serde(default = "default_planned")]
    pub status: String,
    #[serde(default)]
    pub bank_cache: Option<String>,
    #[serde(default)]
    pub bank_repo: Option<String>,
    #[serde(default)]
    pub bank_version: Option<String>,
}

fn default_planned() -> String {
    "planned".into()
}

pub async fn create_milestone(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateMilestoneBody>,
) -> ApiResult<(StatusCode, Json<Milestone>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let now = now_iso();
    let m = Milestone {
        id: Uuid::now_v7().to_string(),
        project_id: project.id,
        name: body.name.trim().to_owned(),
        description: body.description,
        start_date: body.start_date.filter(|s| !s.trim().is_empty()),
        target_date: body.target_date.filter(|s| !s.trim().is_empty()),
        status: body.status,
        bank_cache: body.bank_cache.filter(|s| !s.trim().is_empty()),
        bank_repo: body.bank_repo.filter(|s| !s.trim().is_empty()),
        bank_version: body.bank_version.filter(|s| !s.trim().is_empty()),
        created_at: now.clone(),
        updated_at: now,
    };
    sqlx::query(
        concat!(
            "INSERT INTO milestones (id, project_id, name, description, start_date, target_date, status, bank_cache, bank_repo, bank_version, created_at, updated_at) ",
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ),
    )
    .bind(&m.id)
    .bind(&m.project_id)
    .bind(&m.name)
    .bind(&m.description)
    .bind(&m.start_date)
    .bind(&m.target_date)
    .bind(&m.status)
    .bind(&m.bank_cache)
    .bind(&m.bank_repo)
    .bind(&m.bank_version)
    .bind(&m.created_at)
    .bind(&m.updated_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(m)))
}

#[derive(Deserialize)]
pub struct UpdateMilestoneBody {
    pub name: Option<String>,
    pub description: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub start_date: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub target_date: Option<Option<String>>,
    pub status: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub bank_cache: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub bank_repo: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub bank_version: Option<Option<String>>,
}

pub async fn update_milestone(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, mid)): Path<(String, String)>,
    Json(body): Json<UpdateMilestoneBody>,
) -> ApiResult<Json<Milestone>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let mut m: Milestone =
        sqlx::query_as("SELECT * FROM milestones WHERE id = ? AND project_id = ?")
            .bind(&mid)
            .bind(&project.id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("milestone not found".into()))?;
    if let Some(n) = body.name {
        m.name = n.trim().to_owned();
    }
    if let Some(d) = body.description {
        m.description = d;
    }
    if let Some(sd) = body.start_date {
        m.start_date = sd.filter(|s| !s.trim().is_empty());
    }
    if let Some(td) = body.target_date {
        m.target_date = td.filter(|s| !s.trim().is_empty());
    }
    if let Some(st) = body.status {
        m.status = st;
    }
    if let Some(bc) = body.bank_cache {
        m.bank_cache = bc.filter(|s| !s.trim().is_empty());
    }
    if let Some(br) = body.bank_repo {
        m.bank_repo = br.filter(|s| !s.trim().is_empty());
    }
    if let Some(bv) = body.bank_version {
        m.bank_version = bv.filter(|s| !s.trim().is_empty());
    }
    m.updated_at = now_iso();
    sqlx::query(
        "UPDATE milestones SET name = ?, description = ?, start_date = ?, target_date = ?, status = ?, bank_cache = ?, bank_repo = ?, bank_version = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&m.name)
    .bind(&m.description)
    .bind(&m.start_date)
    .bind(&m.target_date)
    .bind(&m.status)
    .bind(&m.bank_cache)
    .bind(&m.bank_repo)
    .bind(&m.bank_version)
    .bind(&m.updated_at)
    .bind(&m.id)
    .execute(&state.pool)
    .await?;
    Ok(Json(m))
}

pub async fn delete_milestone(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, mid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    sqlx::query("DELETE FROM milestones WHERE id = ? AND project_id = ?")
        .bind(&mid)
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": mid })))
}

pub async fn milestone_changelog(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, mid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let m: Milestone = sqlx::query_as(
        "SELECT * FROM milestones WHERE project_id = ? AND (id = ? OR lower(name) = ?)",
    )
    .bind(&project.id)
    .bind(&mid)
    .bind(mid.to_ascii_lowercase())
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::NotFound("milestone not found".into()))?;

    let rows: Vec<TicketRow> = sqlx::query_as(
        "SELECT * FROM tickets WHERE milestone_id = ? AND archived_at IS NULL ORDER BY kind ASC, number ASC",
    )
    .bind(&m.id)
    .fetch_all(&state.pool)
    .await?;

    let mut md = format!("# {} — {}\n\n", project.key, m.name);
    if let Some(ref ver) = m.bank_version {
        md.push_str(&format!(
            "- **Bank Release:** `{}` (`{}` / `{}`)\n",
            ver,
            m.bank_cache.as_deref().unwrap_or("-"),
            m.bank_repo.as_deref().unwrap_or("-")
        ));
    }
    if let Some(ref target) = m.target_date {
        md.push_str(&format!("- **Target Date:** {target}\n"));
    }
    md.push('\n');
    for kind in ["epic", "story", "task", "bug", "incident", "chore"] {
        let items: Vec<&TicketRow> = rows.iter().filter(|t| t.kind == kind).collect();
        if items.is_empty() {
            continue;
        }
        md.push_str(&format!("## {}s\n", capitalize(kind)));
        for t in items {
            let mark = if t.completed_at.is_some() { "x" } else { " " };
            md.push_str(&format!("- [{mark}] **{}** {}\n", t.key_text, t.title));
        }
        md.push('\n');
    }

    Ok(Json(json!({
        "milestone": m,
        "ticket_count": rows.len(),
        "markdown": md,
    })))
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
    }
}

// --- Triage ---

pub async fn list_triage(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<TicketSummary>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows: Vec<TicketRow> = sqlx::query_as(concat!(
        "SELECT t.* FROM tickets t JOIN workflow_states ws ON ws.id = t.state_id ",
        "WHERE t.project_id = ? AND ws.category = 'triage' AND t.archived_at IS NULL ",
        "ORDER BY t.created_at ASC"
    ))
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(hydrate_summaries(&state, rows).await?))
}

#[derive(Deserialize)]
pub struct TriageActionBody {
    #[serde(default)]
    pub target_state: Option<String>,
    #[serde(default)]
    pub duplicate_of: Option<String>,
    #[serde(default)]
    pub snoozed_until: Option<String>,
}

pub async fn triage_action(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, action)): Path<(String, String)>,
    Json(body): Json<TriageActionBody>,
) -> ApiResult<Json<TicketSummary>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let mut ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_triage(&ticket.project_key)?;

    let now = now_iso();
    match action.as_str() {
        "accept" => {
            let target_ws: WorkflowState = if let Some(ref s) = body.target_state {
                sqlx::query_as(
                    "SELECT * FROM workflow_states WHERE project_id = ? AND (id = ? OR lower(slug) = ?)",
                )
                .bind(&ticket.project_id)
                .bind(s)
                .bind(s.to_ascii_lowercase())
                .fetch_optional(&state.pool)
                .await?
                .ok_or_else(|| ApiError::BadRequest("invalid target_state".into()))?
            } else {
                sqlx::query_as(
                    "SELECT * FROM workflow_states WHERE project_id = ? AND category IN ('unstarted', 'backlog') ORDER BY is_default DESC, position ASC LIMIT 1",
                )
                .bind(&ticket.project_id)
                .fetch_one(&state.pool)
                .await?
            };
            ticket.state_id = target_ws.id;
            ticket.snoozed_until = None;
        }
        "decline" => {
            let canceled: WorkflowState = sqlx::query_as(
                "SELECT * FROM workflow_states WHERE project_id = ? AND category = 'canceled' ORDER BY position ASC LIMIT 1",
            )
            .bind(&ticket.project_id)
            .fetch_one(&state.pool)
            .await?;
            ticket.state_id = canceled.id;
        }
        "duplicate" => {
            let dup_ref = body
                .duplicate_of
                .as_deref()
                .ok_or_else(|| ApiError::BadRequest("duplicate_of is required".into()))?;
            let dup_target = resolve_ticket(&state, dup_ref).await?;
            let canceled: WorkflowState = sqlx::query_as(
                "SELECT * FROM workflow_states WHERE project_id = ? AND category = 'canceled' ORDER BY position ASC LIMIT 1",
            )
            .bind(&ticket.project_id)
            .fetch_one(&state.pool)
            .await?;
            ticket.state_id = canceled.id;
            let _ = sqlx::query(
                "INSERT OR IGNORE INTO ticket_links (id, source_ticket_id, target_ticket_id, kind, created_by, created_at) VALUES (?, ?, ?, 'duplicates', ?, ?)",
            )
            .bind(Uuid::now_v7().to_string())
            .bind(&ticket.id)
            .bind(&dup_target.id)
            .bind(&principal.sub)
            .bind(&now)
            .execute(&state.pool)
            .await;
        }
        "snooze" => {
            ticket.snoozed_until = body
                .snoozed_until
                .or_else(|| Some((chrono::Utc::now() + chrono::Duration::days(3)).to_rfc3339()));
        }
        other => {
            return Err(ApiError::BadRequest(format!(
                "unknown triage action {other:?} (expected accept|decline|duplicate|snooze)"
            )));
        }
    }

    ticket.updated_at = now;
    sqlx::query("UPDATE tickets SET state_id = ?, snoozed_until = ?, updated_at = ? WHERE id = ?")
        .bind(&ticket.state_id)
        .bind(&ticket.snoozed_until)
        .bind(&ticket.updated_at)
        .bind(&ticket.id)
        .execute(&state.pool)
        .await?;

    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            &format!("triage.{action}"),
            json!({}),
        )
        .await;
    let summary = hydrate_summaries(&state, vec![ticket])
        .await?
        .pop()
        .unwrap();
    Ok(Json(summary))
}

// --- Inbox / Notifications ---

pub async fn list_inbox(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<Notification>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let rows = sqlx::query_as(
        "SELECT * FROM notifications WHERE recipient = ? ORDER BY created_at DESC LIMIT 100",
    )
    .bind(&principal.sub)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
}

pub async fn mark_inbox_read(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    sqlx::query("UPDATE notifications SET read_at = ? WHERE id = ? AND recipient = ?")
        .bind(now_iso())
        .bind(&id)
        .bind(&principal.sub)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "read": id })))
}

pub async fn mark_inbox_read_all(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let count =
        sqlx::query("UPDATE notifications SET read_at = ? WHERE recipient = ? AND read_at IS NULL")
            .bind(now_iso())
            .bind(&principal.sub)
            .execute(&state.pool)
            .await?
            .rows_affected();
    Ok(Json(json!({ "marked_read": count })))
}

// --- Live SSE Event Stream ---

#[derive(Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    pub project: Option<String>,
}

struct SseCounterGuard(std::sync::Arc<crate::observability::Metrics>);
impl Drop for SseCounterGuard {
    fn drop(&mut self) {
        self.0
            .sse_connections_active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

pub async fn sse_events(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let filter_project = q.project.map(|p| p.trim().to_ascii_uppercase());
    if let Some(ref pk) = filter_project {
        principal.require_project_read(pk)?;
    }

    state
        .metrics
        .sse_connections_active
        .fetch_add(1, Ordering::Relaxed);
    let guard = SseCounterGuard(state.metrics.clone());
    let rx = state.events.subscribe();

    let stream = BroadcastStream::new(rx).filter_map(move |item| {
        let _keep = &guard;
        let ev = item.ok()?;
        if let Some(ref pk) = filter_project
            && ev.project_key.as_deref() != Some(pk.as_str())
        {
            return None;
        }
        if let Some(ref pk) = ev.project_key
            && !principal.perm_for_project(pk).read
        {
            return None;
        }
        let data = serde_json::to_string(&ev).ok()?;
        Some(Ok(Event::default().id(ev.id).event(ev.event).data(data)))
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(20))))
}
