use std::net::SocketAddr;

use axum::{
    Json,
    body::Body,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    db::models::{Dashboard, DashboardWidget, IntakeForm, TicketRow, WorkflowState},
    domain::{
        lexorank::rank_between,
        transitions::record_state_transition,
        workflow::{validate_kind, validate_priority},
    },
    error::{ApiError, ApiResult},
    server::{
        projects::{require_bound_repo, resolve_project},
        state::{AppState, now_iso},
        tickets::hydrate_summaries,
    },
};

// --- Export & Import (Desk JSON, CSV, Jira JSON) ---

#[derive(Deserialize)]
pub struct ExportQuery {
    #[serde(default = "default_json_fmt")]
    pub format: String,
}

fn default_json_fmt() -> String {
    "json".into()
}

pub async fn export_project(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<ExportQuery>,
) -> ApiResult<Response> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows: Vec<TicketRow> = sqlx::query_as(
        "SELECT * FROM tickets WHERE project_id = ? AND archived_at IS NULL ORDER BY number ASC",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    let summaries = hydrate_summaries(&state, rows).await?;

    match q.format.to_ascii_lowercase().as_str() {
        "csv" => {
            let mut csv = String::from(
                "key,kind,title,state,priority,assignee,reporter,estimate_points,start_date,due_at,resolution,labels,created_at\n",
            );
            for s in &summaries {
                let lbls = s
                    .labels
                    .iter()
                    .map(|l| l.name.as_str())
                    .collect::<Vec<_>>()
                    .join(";");
                let fields = [
                    s.ticket.key_text.as_str(),
                    s.ticket.kind.as_str(),
                    s.ticket.title.as_str(),
                    s.state_name.as_str(),
                    s.ticket.priority.as_str(),
                    s.ticket.assignee.as_deref().unwrap_or(""),
                    s.ticket.reporter.as_str(),
                    &s.ticket
                        .estimate_points
                        .map(|p| p.to_string())
                        .unwrap_or_default(),
                    s.ticket.start_date.as_deref().unwrap_or(""),
                    s.ticket.due_at.as_deref().unwrap_or(""),
                    s.ticket.resolution.as_deref().unwrap_or(""),
                    lbls.as_str(),
                    s.ticket.created_at.as_str(),
                ];
                let line = fields
                    .iter()
                    .map(|f| csv_escape(f))
                    .collect::<Vec<_>>()
                    .join(",");
                csv.push_str(&line);
                csv.push('\n');
            }
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
                .header(
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{}-tickets.csv\"", project.key),
                )
                .body(Body::from(csv))
                .map_err(|e| ApiError::Internal(e.into()))?;
            Ok(resp)
        }
        _ => {
            let body = serde_json::to_vec_pretty(&json!({
                "format": "desk-v1",
                "project": project,
                "tickets": summaries,
            }))
            .map_err(|e| ApiError::Internal(e.into()))?;
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{}-tickets.json\"", project.key),
                )
                .body(Body::from(body))
                .map_err(|e| ApiError::Internal(e.into()))?;
            Ok(resp)
        }
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_owned()
    }
}

#[derive(Deserialize)]
pub struct ImportBody {
    #[serde(default = "default_json_fmt")]
    pub format: String,
    pub payload: Value,
}

struct ImportedTicketSpec {
    title: String,
    description_md: String,
    kind: String,
    priority: String,
    assignee: Option<String>,
    due_at: Option<String>,
    labels: Vec<String>,
}

pub async fn import_project(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<ImportBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    require_bound_repo(&project)?;

    let specs = match body.format.to_ascii_lowercase().as_str() {
        "csv" => {
            let text = body
                .payload
                .as_str()
                .ok_or_else(|| ApiError::BadRequest("csv import expects string payload".into()))?;
            parse_csv_tickets(text)?
        }
        "jira" => parse_jira_json(&body.payload)?,
        _ => parse_desk_json(&body.payload)?,
    };

    let ws: WorkflowState = sqlx::query_as(
        "SELECT * FROM workflow_states WHERE project_id = ? ORDER BY is_default DESC, position ASC LIMIT 1",
    )
    .bind(&project.id)
    .fetch_one(&state.pool)
    .await?;

    let now = now_iso();
    let mut created_keys = Vec::with_capacity(specs.len());
    let mut tx = state.pool.begin().await?;

    for spec in specs {
        let next_num: i64 = sqlx::query_scalar(
            "UPDATE projects SET next_issue_number = next_issue_number + 1, updated_at = ? WHERE id = ? RETURNING next_issue_number - 1",
        )
        .bind(&now)
        .bind(&project.id)
        .fetch_one(&mut *tx)
        .await?;
        let key_text = format!("{}-{next_num}", project.key);
        let tid = Uuid::now_v7().to_string();
        sqlx::query(concat!(
            "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, description_md, ",
            "state_id, priority, assignee, reporter, due_at, board_rank, created_at, updated_at) ",
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ))
        .bind(&tid)
        .bind(&project.id)
        .bind(&project.key)
        .bind(next_num)
        .bind(&key_text)
        .bind(&spec.kind)
        .bind(&spec.title)
        .bind(&spec.description_md)
        .bind(&ws.id)
        .bind(&spec.priority)
        .bind(&spec.assignee)
        .bind(&principal.sub)
        .bind(&spec.due_at)
        .bind(rank_between(None, None))
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await?;

        for lbl in spec.labels {
            if lbl.trim().is_empty() {
                continue;
            }
            let lid: Option<String> = sqlx::query_scalar(
                "SELECT id FROM labels WHERE (project_id = ? OR project_id IS NULL) AND lower(name) = ?",
            )
            .bind(&project.id)
            .bind(lbl.to_ascii_lowercase())
            .fetch_optional(&mut *tx)
            .await?;
            let lid = match lid {
                Some(id) => id,
                None => {
                    let id = Uuid::now_v7().to_string();
                    sqlx::query("INSERT INTO labels (id, project_id, name, color, description) VALUES (?, ?, ?, '#64748b', '')")
                        .bind(&id)
                        .bind(&project.id)
                        .bind(lbl.trim())
                        .execute(&mut *tx)
                        .await?;
                    id
                }
            };
            sqlx::query("INSERT OR IGNORE INTO ticket_labels (ticket_id, label_id) VALUES (?, ?)")
                .bind(&tid)
                .bind(&lid)
                .execute(&mut *tx)
                .await?;
        }
        created_keys.push(key_text);
    }

    tx.commit().await?;
    state.emit_and_dispatch(
        "ticket.imported",
        Some(project.id),
        Some(project.key),
        None,
        &principal.sub,
        json!({ "imported_count": created_keys.len() }),
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({ "imported_count": created_keys.len(), "keys": created_keys })),
    ))
}

fn normalize_kind_loose(raw: &str) -> String {
    validate_kind(raw).unwrap_or_else(|_| match raw.to_ascii_lowercase().as_str() {
        "defect" | "error" => "bug".into(),
        "feature" | "improvement" => "story".into(),
        _ => "task".into(),
    })
}

fn normalize_prio_loose(raw: &str) -> String {
    validate_priority(raw).unwrap_or_else(|_| match raw.to_ascii_lowercase().as_str() {
        "highest" | "blocker" | "critical" | "p0" => "urgent".into(),
        "major" | "p1" => "high".into(),
        "minor" | "p3" => "low".into(),
        "lowest" | "trivial" => "none".into(),
        _ => "medium".into(),
    })
}

fn parse_desk_json(val: &Value) -> ApiResult<Vec<ImportedTicketSpec>> {
    let arr = val
        .get("tickets")
        .and_then(Value::as_array)
        .or_else(|| val.as_array())
        .ok_or_else(|| ApiError::BadRequest("expected JSON array or { tickets: [...] }".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        if title.is_empty() {
            continue;
        }
        let labels = item
            .get("labels")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| {
                        v.as_str()
                            .or_else(|| v.get("name").and_then(Value::as_str))
                            .map(ToOwned::to_owned)
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push(ImportedTicketSpec {
            title,
            description_md: item
                .get("description_md")
                .or_else(|| item.get("description"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            kind: normalize_kind_loose(item.get("kind").and_then(Value::as_str).unwrap_or("task")),
            priority: normalize_prio_loose(
                item.get("priority")
                    .and_then(Value::as_str)
                    .unwrap_or("medium"),
            ),
            assignee: item
                .get("assignee")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            due_at: item
                .get("due_at")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            labels,
        });
    }
    Ok(out)
}

fn parse_jira_json(val: &Value) -> ApiResult<Vec<ImportedTicketSpec>> {
    let arr = val
        .get("issues")
        .and_then(Value::as_array)
        .or_else(|| val.as_array())
        .ok_or_else(|| ApiError::BadRequest("expected Jira JSON { issues: [...] }".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for issue in arr {
        let fields = issue.get("fields").unwrap_or(issue);
        let title = fields
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        if title.is_empty() {
            continue;
        }
        let kind_raw = fields
            .pointer("/issuetype/name")
            .and_then(Value::as_str)
            .unwrap_or("task");
        let prio_raw = fields
            .pointer("/priority/name")
            .and_then(Value::as_str)
            .unwrap_or("medium");
        let assignee = fields
            .pointer("/assignee/name")
            .or_else(|| fields.pointer("/assignee/displayName"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let labels = fields
            .get("labels")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        out.push(ImportedTicketSpec {
            title,
            description_md: fields
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            kind: normalize_kind_loose(kind_raw),
            priority: normalize_prio_loose(prio_raw),
            assignee,
            due_at: fields
                .get("duedate")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            labels,
        });
    }
    Ok(out)
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            cols.push(cur);
            cur = String::new();
        } else {
            cur.push(c);
        }
    }
    cols.push(cur);
    cols
}

fn parse_csv_tickets(text: &str) -> ApiResult<Vec<ImportedTicketSpec>> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header_line = lines
        .next()
        .ok_or_else(|| ApiError::BadRequest("empty CSV payload".into()))?;
    let headers: Vec<String> = parse_csv_line(header_line)
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let col_idx = |names: &[&str]| -> Option<usize> {
        headers.iter().position(|h| names.contains(&h.as_str()))
    };
    let title_i = col_idx(&["title", "summary"])
        .ok_or_else(|| ApiError::BadRequest("CSV requires a 'title' or 'summary' column".into()))?;
    let desc_i = col_idx(&["description_md", "description"]);
    let kind_i = col_idx(&["kind", "type", "issue type"]);
    let prio_i = col_idx(&["priority"]);
    let assg_i = col_idx(&["assignee"]);
    let due_i = col_idx(&["due_at", "due", "due date"]);
    let lbl_i = col_idx(&["labels"]);

    let mut out = Vec::new();
    for line in lines {
        let cols = parse_csv_line(line);
        let get = |i: Option<usize>| -> &str {
            i.and_then(|idx| cols.get(idx))
                .map(String::as_str)
                .unwrap_or("")
                .trim()
        };
        let title = cols.get(title_i).map(String::as_str).unwrap_or("").trim();
        if title.is_empty() {
            continue;
        }
        let labels: Vec<String> = get(lbl_i)
            .split([';', '|'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        out.push(ImportedTicketSpec {
            title: title.to_owned(),
            description_md: get(desc_i).to_owned(),
            kind: normalize_kind_loose(get(kind_i)),
            priority: normalize_prio_loose(get(prio_i)),
            assignee: Some(get(assg_i).to_owned()).filter(|s| !s.is_empty()),
            due_at: Some(get(due_i).to_owned()).filter(|s| !s.is_empty()),
            labels,
        });
    }
    Ok(out)
}

// --- Dashboards & Widgets ---

pub async fn list_dashboards(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<Value>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let rows: Vec<Dashboard> =
        sqlx::query_as("SELECT * FROM dashboards WHERE owner = ? OR shared = 1 ORDER BY name ASC")
            .bind(&principal.sub)
            .fetch_all(&state.pool)
            .await?;
    let mut out = Vec::with_capacity(rows.len());
    for d in rows {
        let widgets: Vec<DashboardWidget> = sqlx::query_as(
            "SELECT * FROM dashboard_widgets WHERE dashboard_id = ? ORDER BY position ASC",
        )
        .bind(&d.id)
        .fetch_all(&state.pool)
        .await?;
        out.push(json!({ "dashboard": d, "widgets": widgets }));
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct CreateDashboardBody {
    pub project_key: Option<String>,
    pub name: String,
    #[serde(default)]
    pub shared: bool,
}

pub async fn create_dashboard(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateDashboardBody>,
) -> ApiResult<(StatusCode, Json<Dashboard>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project_id = if let Some(ref k) = body.project_key {
        let p = resolve_project(&state, k).await?;
        principal.require_project_read(&p.key)?;
        Some(p.id)
    } else {
        None
    };
    let now = now_iso();
    let d = Dashboard {
        id: Uuid::now_v7().to_string(),
        project_id,
        owner: principal.sub,
        shared: if body.shared { 1 } else { 0 },
        name: body.name.trim().to_owned(),
        created_at: now.clone(),
        updated_at: now,
    };
    sqlx::query(
        "INSERT INTO dashboards (id, project_id, owner, shared, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&d.id)
    .bind(&d.project_id)
    .bind(&d.owner)
    .bind(d.shared)
    .bind(&d.name)
    .bind(&d.created_at)
    .bind(&d.updated_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(d)))
}

#[derive(Deserialize)]
pub struct CreateWidgetBody {
    pub kind: String,
    pub title: String,
    #[serde(default)]
    pub config: Value,
}

pub async fn add_dashboard_widget(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(dash_id): Path<String>,
    Json(body): Json<CreateWidgetBody>,
) -> ApiResult<(StatusCode, Json<DashboardWidget>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let dashboard: Dashboard = sqlx::query_as("SELECT * FROM dashboards WHERE id = ?")
        .bind(&dash_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("dashboard not found".into()))?;
    if dashboard.owner != principal.sub && !principal.admin {
        return Err(ApiError::Forbidden(
            "insufficient permissions to modify dashboard".into(),
        ));
    }
    let pos: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(position), -1) + 1 FROM dashboard_widgets WHERE dashboard_id = ?",
    )
    .bind(&dash_id)
    .fetch_one(&state.pool)
    .await?;
    let w = DashboardWidget {
        id: Uuid::now_v7().to_string(),
        dashboard_id: dash_id,
        kind: body.kind.trim().to_owned(),
        title: body.title.trim().to_owned(),
        config_json: if body.config.is_null() {
            "{}".into()
        } else {
            body.config.to_string()
        },
        position: pos,
    };
    sqlx::query(
        "INSERT INTO dashboard_widgets (id, dashboard_id, kind, title, config_json, position) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&w.id)
    .bind(&w.dashboard_id)
    .bind(&w.kind)
    .bind(&w.title)
    .bind(&w.config_json)
    .bind(w.position)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(w)))
}

pub async fn delete_dashboard(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(dash_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    if principal.admin {
        sqlx::query("DELETE FROM dashboards WHERE id = ?")
            .bind(&dash_id)
            .execute(&state.pool)
            .await?;
    } else {
        sqlx::query("DELETE FROM dashboards WHERE id = ? AND owner = ?")
            .bind(&dash_id)
            .bind(&principal.sub)
            .execute(&state.pool)
            .await?;
    }
    Ok(Json(json!({ "deleted": dash_id })))
}

pub async fn project_dashboard_summary(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;

    let by_category: Vec<(String, i64)> = sqlx::query_as(concat!(
        "SELECT ws.category, COUNT(*) FROM tickets t JOIN workflow_states ws ON ws.id = t.state_id ",
        "WHERE t.project_id = ? AND t.archived_at IS NULL GROUP BY ws.category"
    ))
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    let by_priority: Vec<(String, i64)> = sqlx::query_as(
        "SELECT priority, COUNT(*) FROM tickets WHERE project_id = ? AND archived_at IS NULL GROUP BY priority",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    let by_assignee: Vec<(String, i64)> = sqlx::query_as(concat!(
        "SELECT COALESCE(t.assignee, 'unassigned'), COUNT(*) FROM tickets t ",
        "JOIN workflow_states ws ON ws.id = t.state_id ",
        "WHERE t.project_id = ? AND t.archived_at IS NULL AND ws.category NOT IN ('completed', 'canceled') ",
        "GROUP BY COALESCE(t.assignee, 'unassigned') ORDER BY COUNT(*) DESC LIMIT 12"
    ))
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    let sla_breached: i64 = sqlx::query_scalar(concat!(
        "SELECT COUNT(*) FROM ticket_sla_state s JOIN tickets t ON t.id = s.ticket_id ",
        "WHERE t.project_id = ? AND (s.breached_response = 1 OR s.breached_resolution = 1) AND s.resolved_at IS NULL"
    ))
    .bind(&project.id)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(json!({
        "project": project.key,
        "by_category": by_category,
        "by_priority": by_priority,
        "by_assignee": by_assignee,
        "sla_breached": sla_breached,
    })))
}

// --- Public / Authenticated Intake Forms ---

pub async fn get_intake_form(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(slug): Path<String>,
) -> ApiResult<Json<IntakeForm>> {
    let form: IntakeForm = sqlx::query_as("SELECT * FROM intake_forms WHERE slug = ?")
        .bind(slug.trim())
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("intake form not found".into()))?;
    if form.public_enabled == 0 {
        let _ = state.authenticate(&headers, Some(peer)).await?;
    }
    Ok(Json(form))
}

#[derive(Deserialize)]
pub struct SubmitIntakeBody {
    pub title: String,
    #[serde(default)]
    pub description_md: String,
    #[serde(default)]
    pub reporter_name: Option<String>,
    #[serde(default)]
    pub priority: Option<String>,
}

pub async fn submit_intake_form(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Json(body): Json<SubmitIntakeBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let form: IntakeForm = sqlx::query_as("SELECT * FROM intake_forms WHERE slug = ?")
        .bind(slug.trim())
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("intake form not found".into()))?;

    let reporter = if form.require_auth != 0 || form.public_enabled == 0 {
        state.authenticate(&headers, Some(peer)).await?.sub
    } else {
        match state.authenticate(&headers, Some(peer)).await {
            Ok(p) => p.sub,
            Err(_) => body
                .reporter_name
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "external-intake".into()),
        }
    };

    let title = body.title.trim();
    if title.is_empty() {
        return Err(ApiError::BadRequest("title is required".into()));
    }
    let project = resolve_project(&state, &form.project_id).await?;
    require_bound_repo(&project)?;
    let triage_ws: WorkflowState = sqlx::query_as(
        "SELECT * FROM workflow_states WHERE project_id = ? ORDER BY CASE category WHEN 'triage' THEN 0 ELSE 1 END, position ASC LIMIT 1",
    )
    .bind(&project.id)
    .fetch_one(&state.pool)
    .await?;

    let prio = body
        .priority
        .as_deref()
        .and_then(|p| validate_priority(p).ok())
        .unwrap_or_else(|| form.default_priority.clone());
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
    sqlx::query(concat!(
        "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, description_md, ",
        "state_id, priority, reporter, board_rank, created_at, updated_at) ",
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ))
    .bind(&tid)
    .bind(&project.id)
    .bind(&project.key)
    .bind(next_num)
    .bind(&key_text)
    .bind(&form.default_kind)
    .bind(title)
    .bind(&body.description_md)
    .bind(&triage_ws.id)
    .bind(&prio)
    .bind(&reporter)
    .bind(rank_between(None, None))
    .bind(&now)
    .bind(&now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    record_state_transition(&state.pool, &tid, &project.id, None, &triage_ws, &reporter).await;
    state.emit_and_dispatch(
        "ticket.created",
        Some(project.id),
        Some(project.key),
        Some(key_text.clone()),
        &reporter,
        json!({ "ticket_key": key_text }),
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({ "ticket_key": key_text, "state": triage_ws.slug })),
    ))
}
