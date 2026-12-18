use std::net::SocketAddr;

use axum::{
    Json,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    db::models::{
        AutomationRule, CustomField, Label, Project, SavedView, TicketTemplate, WorkflowState,
    },
    domain::workflow::{
        DEFAULT_WORKFLOW_STATES, normalize_project_key, slugify, validate_category,
        validate_field_type, validate_kind, validate_priority,
    },
    error::{ApiError, ApiResult},
    server::state::{AppState, now_iso},
};

pub async fn resolve_project(state: &AppState, key_or_id: &str) -> ApiResult<Project> {
    let upper = key_or_id.trim().to_ascii_uppercase();
    sqlx::query_as::<_, Project>("SELECT * FROM projects WHERE upper(key) = ? OR id = ?")
        .bind(&upper)
        .bind(key_or_id.trim())
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("project {key_or_id:?} not found")))
}

#[derive(Deserialize)]
pub struct ListProjectsQuery {
    #[serde(default)]
    pub include_archived: bool,
}

pub async fn list_projects(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ListProjectsQuery>,
) -> ApiResult<Json<Vec<Project>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let rows: Vec<Project> = if q.include_archived {
        sqlx::query_as("SELECT * FROM projects ORDER BY key ASC")
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_as("SELECT * FROM projects WHERE archived_at IS NULL ORDER BY key ASC")
            .fetch_all(&state.pool)
            .await?
    };
    let filtered = rows
        .into_iter()
        .filter(|p| principal.perm_for_project(&p.key).read)
        .collect();
    Ok(Json(filtered))
}

#[derive(Deserialize)]
pub struct CreateProjectBody {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub visibility: Option<String>,
    #[serde(default)]
    pub repo_binding: Option<String>,
}

pub async fn create_project(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateProjectBody>,
) -> ApiResult<(StatusCode, Json<Project>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    if !principal.can_create_project() {
        return Err(ApiError::Forbidden("cannot create projects".into()));
    }
    let key = normalize_project_key(&body.key).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("project name is required".into()));
    }
    let now = now_iso();
    let project = Project {
        id: Uuid::now_v7().to_string(),
        key: key.clone(),
        name: name.to_owned(),
        description: body.description,
        icon: body.icon.unwrap_or_else(|| "folder".into()),
        color: body.color.unwrap_or_else(|| "#6366f1".into()),
        visibility: body.visibility.unwrap_or_else(|| "internal".into()),
        next_issue_number: 1,
        repo_binding: body.repo_binding.filter(|s| !s.trim().is_empty()),
        archived_at: None,
        created_at: now.clone(),
        updated_at: now,
    };

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        concat!(
            "INSERT INTO projects (id, key, name, description, icon, color, visibility, next_issue_number, repo_binding, created_at, updated_at) ",
            "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)"
        ),
    )
    .bind(&project.id)
    .bind(&project.key)
    .bind(&project.name)
    .bind(&project.description)
    .bind(&project.icon)
    .bind(&project.color)
    .bind(&project.visibility)
    .bind(&project.repo_binding)
    .bind(&project.created_at)
    .bind(&project.updated_at)
    .execute(&mut *tx)
    .await?;

    for seed in DEFAULT_WORKFLOW_STATES {
        sqlx::query(
            concat!(
                "INSERT INTO workflow_states (id, project_id, name, slug, category, color, position, is_default) ",
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            ),
        )
        .bind(Uuid::now_v7().to_string())
        .bind(&project.id)
        .bind(seed.name)
        .bind(seed.slug)
        .bind(seed.category)
        .bind(seed.color)
        .bind(seed.position)
        .bind(if seed.is_default { 1 } else { 0 })
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    state
        .record_activity(
            &project.id,
            None,
            &principal.sub,
            "project.created",
            json!({ "key": project.key }),
        )
        .await;
    state.emit_and_dispatch(
        "project.created",
        Some(project.id.clone()),
        Some(project.key.clone()),
        None,
        &principal.sub,
        json!({ "project": project }),
    );
    Ok((StatusCode::CREATED, Json(project)))
}

pub async fn get_project(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let states: Vec<WorkflowState> =
        sqlx::query_as("SELECT * FROM workflow_states WHERE project_id = ? ORDER BY position ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    let labels: Vec<Label> = sqlx::query_as(
        "SELECT * FROM labels WHERE project_id = ? OR project_id IS NULL ORDER BY name ASC",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    let fields: Vec<CustomField> =
        sqlx::query_as("SELECT * FROM custom_fields WHERE project_id = ? ORDER BY position ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(json!({
        "project": project,
        "states": states,
        "labels": labels,
        "fields": fields,
    })))
}

#[derive(Deserialize)]
pub struct UpdateProjectBody {
    pub name: Option<String>,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub visibility: Option<String>,
    pub repo_binding: Option<Option<String>>,
    pub archived: Option<bool>,
}

pub async fn update_project(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<UpdateProjectBody>,
) -> ApiResult<Json<Project>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let mut project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;

    if let Some(n) = body.name {
        let t = n.trim();
        if t.is_empty() {
            return Err(ApiError::BadRequest("project name cannot be empty".into()));
        }
        project.name = t.to_owned();
    }
    if let Some(d) = body.description {
        project.description = d;
    }
    if let Some(i) = body.icon {
        project.icon = i;
    }
    if let Some(c) = body.color {
        project.color = c;
    }
    if let Some(v) = body.visibility {
        project.visibility = v;
    }
    if let Some(rb) = body.repo_binding {
        project.repo_binding = rb.filter(|s| !s.trim().is_empty());
    }
    if let Some(arch) = body.archived {
        project.archived_at = if arch { Some(now_iso()) } else { None };
    }
    project.updated_at = now_iso();

    sqlx::query(
        "UPDATE projects SET name = ?, description = ?, icon = ?, color = ?, visibility = ?, repo_binding = ?, archived_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&project.name)
    .bind(&project.description)
    .bind(&project.icon)
    .bind(&project.color)
    .bind(&project.visibility)
    .bind(&project.repo_binding)
    .bind(&project.archived_at)
    .bind(&project.updated_at)
    .bind(&project.id)
    .execute(&state.pool)
    .await?;

    Ok(Json(project))
}

pub async fn delete_project(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_admin(&project.key)?;
    sqlx::query("DELETE FROM projects WHERE id = ?")
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": project.key })))
}

// --- Workflow states ---

pub async fn list_states(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<WorkflowState>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows =
        sqlx::query_as("SELECT * FROM workflow_states WHERE project_id = ? ORDER BY position ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateStateBody {
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub position: Option<i64>,
    #[serde(default)]
    pub wip_limit: Option<i64>,
    #[serde(default)]
    pub is_default: bool,
}

pub async fn create_state(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateStateBody>,
) -> ApiResult<(StatusCode, Json<WorkflowState>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let cat = validate_category(&body.category).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let slug = slugify(&body.name);
    if slug.is_empty() {
        return Err(ApiError::BadRequest("state name is required".into()));
    }
    let pos =
        match body.position {
            Some(p) => p,
            None => sqlx::query_scalar::<_, i64>(
                "SELECT COALESCE(MAX(position), -1) + 1 FROM workflow_states WHERE project_id = ?",
            )
            .bind(&project.id)
            .fetch_one(&state.pool)
            .await?,
        };
    let ws = WorkflowState {
        id: Uuid::now_v7().to_string(),
        project_id: project.id.clone(),
        name: body.name.trim().to_owned(),
        slug,
        category: cat,
        color: body.color.unwrap_or_else(|| "#64748b".into()),
        position: pos,
        wip_limit: body.wip_limit,
        is_default: if body.is_default { 1 } else { 0 },
    };
    if body.is_default {
        sqlx::query("UPDATE workflow_states SET is_default = 0 WHERE project_id = ?")
            .bind(&project.id)
            .execute(&state.pool)
            .await?;
    }
    sqlx::query(
        "INSERT INTO workflow_states (id, project_id, name, slug, category, color, position, wip_limit, is_default) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&ws.id)
    .bind(&ws.project_id)
    .bind(&ws.name)
    .bind(&ws.slug)
    .bind(&ws.category)
    .bind(&ws.color)
    .bind(ws.position)
    .bind(ws.wip_limit)
    .bind(ws.is_default)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(ws)))
}

#[derive(Deserialize)]
pub struct UpdateStateBody {
    pub name: Option<String>,
    pub category: Option<String>,
    pub color: Option<String>,
    pub position: Option<i64>,
    pub wip_limit: Option<Option<i64>>,
    pub is_default: Option<bool>,
}

pub async fn update_state(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, state_id)): Path<(String, String)>,
    Json(body): Json<UpdateStateBody>,
) -> ApiResult<Json<WorkflowState>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let mut ws: WorkflowState =
        sqlx::query_as("SELECT * FROM workflow_states WHERE id = ? AND project_id = ?")
            .bind(&state_id)
            .bind(&project.id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("workflow state not found".into()))?;
    if let Some(n) = body.name {
        ws.name = n.trim().to_owned();
        ws.slug = slugify(&ws.name);
    }
    if let Some(c) = body.category {
        ws.category = validate_category(&c).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    if let Some(col) = body.color {
        ws.color = col;
    }
    if let Some(pos) = body.position {
        ws.position = pos;
    }
    if let Some(wip) = body.wip_limit {
        ws.wip_limit = wip;
    }
    if let Some(def) = body.is_default {
        if def {
            sqlx::query("UPDATE workflow_states SET is_default = 0 WHERE project_id = ?")
                .bind(&project.id)
                .execute(&state.pool)
                .await?;
        }
        ws.is_default = if def { 1 } else { 0 };
    }
    sqlx::query(
        "UPDATE workflow_states SET name = ?, slug = ?, category = ?, color = ?, position = ?, wip_limit = ?, is_default = ? WHERE id = ?",
    )
    .bind(&ws.name)
    .bind(&ws.slug)
    .bind(&ws.category)
    .bind(&ws.color)
    .bind(ws.position)
    .bind(ws.wip_limit)
    .bind(ws.is_default)
    .bind(&ws.id)
    .execute(&state.pool)
    .await?;
    Ok(Json(ws))
}

pub async fn delete_state(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, state_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let in_use: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tickets WHERE state_id = ?")
        .bind(&state_id)
        .fetch_one(&state.pool)
        .await?;
    if in_use > 0 {
        return Err(ApiError::Conflict(
            "cannot delete workflow state while tickets reference it".into(),
        ));
    }
    sqlx::query("DELETE FROM workflow_states WHERE id = ? AND project_id = ?")
        .bind(&state_id)
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": state_id })))
}

// --- Labels ---

pub async fn list_labels(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<Label>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows = sqlx::query_as(
        "SELECT * FROM labels WHERE project_id = ? OR project_id IS NULL ORDER BY name ASC",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateLabelBody {
    pub name: String,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub global: bool,
}

pub async fn create_label(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateLabelBody>,
) -> ApiResult<(StatusCode, Json<Label>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("label name is required".into()));
    }
    let label = Label {
        id: Uuid::now_v7().to_string(),
        project_id: if body.global { None } else { Some(project.id) },
        name: name.to_owned(),
        color: body.color.unwrap_or_else(|| "#64748b".into()),
        description: body.description,
    };
    sqlx::query(
        "INSERT INTO labels (id, project_id, name, color, description) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&label.id)
    .bind(&label.project_id)
    .bind(&label.name)
    .bind(&label.color)
    .bind(&label.description)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(label)))
}

pub async fn delete_label(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, label_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    sqlx::query("DELETE FROM labels WHERE id = ? AND (project_id = ? OR project_id IS NULL)")
        .bind(&label_id)
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": label_id })))
}

// --- Custom fields ---

pub async fn list_fields(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<CustomField>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows =
        sqlx::query_as("SELECT * FROM custom_fields WHERE project_id = ? ORDER BY position ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateFieldBody {
    pub name: String,
    pub field_type: String,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub required: bool,
}

pub async fn create_field(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateFieldBody>,
) -> ApiResult<(StatusCode, Json<CustomField>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let ft =
        validate_field_type(&body.field_type).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let slug = slugify(&body.name);
    if slug.is_empty() {
        return Err(ApiError::BadRequest("field name is required".into()));
    }
    let pos: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(position), -1) + 1 FROM custom_fields WHERE project_id = ?",
    )
    .bind(&project.id)
    .fetch_one(&state.pool)
    .await?;
    let field = CustomField {
        id: Uuid::now_v7().to_string(),
        project_id: project.id,
        name: body.name.trim().to_owned(),
        slug,
        field_type: ft,
        options_json: serde_json::to_string(&body.options).unwrap_or_else(|_| "[]".into()),
        required: if body.required { 1 } else { 0 },
        position: pos,
    };
    sqlx::query(
        "INSERT INTO custom_fields (id, project_id, name, slug, field_type, options_json, required, position) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&field.id)
    .bind(&field.project_id)
    .bind(&field.name)
    .bind(&field.slug)
    .bind(&field.field_type)
    .bind(&field.options_json)
    .bind(field.required)
    .bind(field.position)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(field)))
}

pub async fn delete_field(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, field_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    sqlx::query("DELETE FROM custom_fields WHERE id = ? AND project_id = ?")
        .bind(&field_id)
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": field_id })))
}

// --- Templates ---

pub async fn list_templates(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<TicketTemplate>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows =
        sqlx::query_as("SELECT * FROM ticket_templates WHERE project_id = ? ORDER BY name ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateTemplateBody {
    pub name: String,
    #[serde(default = "default_task")]
    pub kind: String,
    #[serde(default = "default_medium")]
    pub priority: String,
    #[serde(default)]
    pub title_prefix: String,
    #[serde(default)]
    pub body_md: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub checklist: Vec<String>,
}

fn default_task() -> String {
    "task".into()
}
fn default_medium() -> String {
    "medium".into()
}

pub async fn create_template(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateTemplateBody>,
) -> ApiResult<(StatusCode, Json<TicketTemplate>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let kind = validate_kind(&body.kind).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let priority =
        validate_priority(&body.priority).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let tpl = TicketTemplate {
        id: Uuid::now_v7().to_string(),
        project_id: project.id,
        name: body.name.trim().to_owned(),
        kind,
        priority,
        title_prefix: body.title_prefix,
        body_md: body.body_md,
        labels_json: serde_json::to_string(&body.labels).unwrap_or_else(|_| "[]".into()),
        checklist_json: serde_json::to_string(&body.checklist).unwrap_or_else(|_| "[]".into()),
        created_at: now_iso(),
    };
    sqlx::query(
        "INSERT INTO ticket_templates (id, project_id, name, kind, priority, title_prefix, body_md, labels_json, checklist_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&tpl.id)
    .bind(&tpl.project_id)
    .bind(&tpl.name)
    .bind(&tpl.kind)
    .bind(&tpl.priority)
    .bind(&tpl.title_prefix)
    .bind(&tpl.body_md)
    .bind(&tpl.labels_json)
    .bind(&tpl.checklist_json)
    .bind(&tpl.created_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(tpl)))
}

pub async fn delete_template(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    sqlx::query("DELETE FROM ticket_templates WHERE id = ? AND project_id = ?")
        .bind(&id)
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": id })))
}

// --- Automation rules ---

pub async fn list_automations(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<AutomationRule>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows = sqlx::query_as(
        "SELECT * FROM automation_rules WHERE project_id = ? ORDER BY created_at ASC",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateAutomationBody {
    pub name: String,
    pub trigger_event: String,
    #[serde(default)]
    pub condition: Value,
    pub action_type: String,
    #[serde(default)]
    pub action: Value,
}

pub async fn create_automation(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateAutomationBody>,
) -> ApiResult<(StatusCode, Json<AutomationRule>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let rule = AutomationRule {
        id: Uuid::now_v7().to_string(),
        project_id: project.id,
        name: body.name.trim().to_owned(),
        enabled: 1,
        trigger_event: body.trigger_event.trim().to_owned(),
        condition_json: body.condition.to_string(),
        action_type: body.action_type.trim().to_owned(),
        action_json: body.action.to_string(),
        created_at: now_iso(),
    };
    sqlx::query(
        "INSERT INTO automation_rules (id, project_id, name, enabled, trigger_event, condition_json, action_type, action_json, created_at) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)",
    )
    .bind(&rule.id)
    .bind(&rule.project_id)
    .bind(&rule.name)
    .bind(&rule.trigger_event)
    .bind(&rule.condition_json)
    .bind(&rule.action_type)
    .bind(&rule.action_json)
    .bind(&rule.created_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

pub async fn delete_automation(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    sqlx::query("DELETE FROM automation_rules WHERE id = ? AND project_id = ?")
        .bind(&id)
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": id })))
}

// --- Saved views ---

pub async fn list_views(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<SavedView>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let rows =
        sqlx::query_as("SELECT * FROM saved_views WHERE owner = ? OR shared = 1 ORDER BY name ASC")
            .bind(&principal.sub)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateViewBody {
    pub project_key: Option<String>,
    pub name: String,
    #[serde(default)]
    pub query: String,
    #[serde(default = "default_board")]
    pub layout: String,
    #[serde(default = "default_state")]
    pub group_by: String,
    #[serde(default)]
    pub shared: bool,
}

fn default_board() -> String {
    "board".into()
}
fn default_state() -> String {
    "state".into()
}

pub async fn create_view(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateViewBody>,
) -> ApiResult<(StatusCode, Json<SavedView>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project_id = if let Some(ref k) = body.project_key {
        let p = resolve_project(&state, k).await?;
        principal.require_project_read(&p.key)?;
        Some(p.id)
    } else {
        None
    };
    let now = now_iso();
    let view = SavedView {
        id: Uuid::now_v7().to_string(),
        project_id,
        owner: principal.sub,
        shared: if body.shared { 1 } else { 0 },
        name: body.name.trim().to_owned(),
        query: body.query,
        layout: body.layout,
        group_by: body.group_by,
        created_at: now.clone(),
        updated_at: now,
    };
    sqlx::query(
        "INSERT INTO saved_views (id, project_id, owner, shared, name, query, layout, group_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&view.id)
    .bind(&view.project_id)
    .bind(&view.owner)
    .bind(view.shared)
    .bind(&view.name)
    .bind(&view.query)
    .bind(&view.layout)
    .bind(&view.group_by)
    .bind(&view.created_at)
    .bind(&view.updated_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub async fn delete_view(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let affected = if principal.admin {
        sqlx::query("DELETE FROM saved_views WHERE id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await?
            .rows_affected()
    } else {
        sqlx::query("DELETE FROM saved_views WHERE id = ? AND owner = ?")
            .bind(&id)
            .bind(&principal.sub)
            .execute(&state.pool)
            .await?
            .rows_affected()
    };
    if affected == 0 {
        return Err(ApiError::NotFound("saved view not found".into()));
    }
    Ok(Json(json!({ "deleted": id })))
}
