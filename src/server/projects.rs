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
        AutomationRule, Component, CustomField, IntakeForm, Label, Project, ProjectMember,
        SavedView, SlaPolicy, TicketTemplate, WorkflowState, WorkflowTransition,
    },
    domain::{
        git_store::{
            DEFAULT_GIT_REF, commit_and_push_project_snapshot, inspect_git_state,
            normalize_git_repo, project_has_bound_repo, resolve_project_git_auth,
            sync_project_git_ref, validate_git_ref, validate_storage_mode,
        },
        workflow::{
            DEFAULT_WORKFLOW_STATES, normalize_project_key, slugify, validate_category,
            validate_field_type, validate_kind, validate_priority,
        },
    },
    error::{ApiError, ApiResult},
    server::{
        deserialize_double_option,
        state::{AppState, now_iso},
    },
};

pub fn require_bound_repo(project: &Project) -> ApiResult<()> {
    if !project_has_bound_repo(project) {
        return Err(ApiError::Conflict(format!(
            "project {} has no Git repository bound; bind a Git repository in project settings before creating or editing tickets",
            project.key
        )));
    }
    Ok(())
}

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
    pub git_provider: Option<String>,
    #[serde(default)]
    pub git_account_id: Option<String>,
    #[serde(default)]
    pub repo_binding: Option<String>,
    #[serde(default)]
    pub repo_url: Option<String>,
    #[serde(default)]
    pub storage_mode: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub artifact_retention_days: Option<Option<i64>>,
    #[serde(default)]
    pub require_checks_on_close: Option<bool>,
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
    let veco_base = state
        .config
        .integrations
        .veco
        .as_ref()
        .map(|v| v.url.as_str());
    let repo = normalize_git_repo(
        body.git_provider.as_deref(),
        body.repo_binding.as_deref(),
        body.repo_url.as_deref(),
        veco_base,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let storage_mode = validate_storage_mode(body.storage_mode.as_deref().unwrap_or("local"))
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let git_ref = validate_git_ref(body.git_ref.as_deref().unwrap_or(DEFAULT_GIT_REF))
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let artifact_retention_days = body.artifact_retention_days.unwrap_or(Some(30));
    if let Some(days) = artifact_retention_days
        && days < 1
    {
        return Err(ApiError::BadRequest(
            "artifact_retention_days must be >= 1 or null for forever".into(),
        ));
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
        git_provider: repo.git_provider,
        git_account_id: body.git_account_id.filter(|s| !s.trim().is_empty()),
        repo_binding: Some(repo.repo_binding),
        repo_url: Some(repo.repo_url),
        storage_mode,
        git_ref,
        last_git_sync_at: None,
        last_git_sync_sha: None,
        last_git_sync_error: None,
        enforce_transitions: 0,
        artifact_retention_days,
        require_checks_on_close: if body.require_checks_on_close.unwrap_or(true) {
            1
        } else {
            0
        },
        archived_at: None,
        created_at: now.clone(),
        updated_at: now,
    };

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        concat!(
            "INSERT INTO projects (id, key, name, description, icon, color, visibility, next_issue_number, ",
            "git_provider, git_account_id, repo_binding, repo_url, storage_mode, git_ref, ",
            "artifact_retention_days, require_checks_on_close, created_at, updated_at) ",
            "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ),
    )
    .bind(&project.id)
    .bind(&project.key)
    .bind(&project.name)
    .bind(&project.description)
    .bind(&project.icon)
    .bind(&project.color)
    .bind(&project.visibility)
    .bind(&project.git_provider)
    .bind(&project.git_account_id)
    .bind(&project.repo_binding)
    .bind(&project.repo_url)
    .bind(&project.storage_mode)
    .bind(&project.git_ref)
    .bind(project.artifact_retention_days)
    .bind(project.require_checks_on_close)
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

    if project.storage_mode == "git" {
        let _ = commit_and_push_project_snapshot(
            &state.pool,
            &state.config.storage.local_dir,
            &state.config.integrations,
            &project,
            &principal.sub,
            &format!("desk: init project {}", project.key),
        )
        .await;
    }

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
    let components: Vec<Component> =
        sqlx::query_as("SELECT * FROM components WHERE project_id = ? ORDER BY name ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    let transitions: Vec<WorkflowTransition> = sqlx::query_as(
        "SELECT * FROM workflow_transitions WHERE project_id = ? ORDER BY created_at ASC",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    let templates: Vec<TicketTemplate> =
        sqlx::query_as("SELECT * FROM ticket_templates WHERE project_id = ? ORDER BY name ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    let automations: Vec<AutomationRule> = sqlx::query_as(
        "SELECT * FROM automation_rules WHERE project_id = ? ORDER BY created_at ASC",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    let sla_policies: Vec<SlaPolicy> =
        sqlx::query_as("SELECT * FROM sla_policies WHERE project_id = ? ORDER BY name ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    let members: Vec<ProjectMember> =
        sqlx::query_as("SELECT * FROM project_members WHERE project_id = ? ORDER BY principal ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    let intake_forms: Vec<IntakeForm> =
        sqlx::query_as("SELECT * FROM intake_forms WHERE project_id = ? ORDER BY title ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(json!({
        "project": project,
        "states": states,
        "labels": labels,
        "fields": fields,
        "components": components,
        "transitions": transitions,
        "templates": templates,
        "automations": automations,
        "sla_policies": sla_policies,
        "members": members,
        "intake_forms": intake_forms,
    })))
}

#[derive(Deserialize)]
pub struct UpdateProjectBody {
    pub name: Option<String>,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub visibility: Option<String>,
    pub git_provider: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub git_account_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub repo_binding: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub repo_url: Option<Option<String>>,
    pub storage_mode: Option<String>,
    pub git_ref: Option<String>,
    pub enforce_transitions: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub artifact_retention_days: Option<Option<i64>>,
    pub require_checks_on_close: Option<bool>,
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
    if body.git_provider.is_some() || body.repo_binding.is_some() || body.repo_url.is_some() {
        let clearing_binding = matches!(body.repo_binding, Some(None))
            || body
                .repo_binding
                .as_ref()
                .and_then(|o| o.as_deref())
                .is_some_and(|s| s.trim().is_empty());
        let has_new_binding = body
            .repo_binding
            .as_ref()
            .and_then(|o| o.as_deref())
            .is_some_and(|s| !s.trim().is_empty());
        let has_new_url = body
            .repo_url
            .as_ref()
            .and_then(|o| o.as_deref())
            .is_some_and(|s| !s.trim().is_empty());
        if clearing_binding && !has_new_url {
            return Err(ApiError::BadRequest(
                "cannot clear repo_binding without providing repo_url; every project requires a Git repository".into(),
            ));
        }
        let binding_is_url = body
            .repo_binding
            .as_ref()
            .and_then(|o| o.as_deref())
            .map(str::trim)
            .is_some_and(|b| {
                b.starts_with("https://")
                    || b.starts_with("http://")
                    || b.starts_with("ssh://")
                    || b.starts_with("git@")
                    || b.starts_with("file://")
            });
        let next_binding = match body.repo_binding {
            Some(opt) => opt.filter(|s| !s.trim().is_empty()),
            None if has_new_url => None,
            None => project.repo_binding.clone(),
        };
        let next_url = match body.repo_url {
            Some(opt) => opt.filter(|s| !s.trim().is_empty()),
            None if has_new_binding => None,
            None if body.git_provider.is_some() && next_binding.is_some() => None,
            None => project.repo_url.clone(),
        };
        let provider_arg = match body.git_provider.as_deref() {
            Some(p) => Some(p),
            None if has_new_url || binding_is_url => None,
            None => Some(project.git_provider.as_str()),
        };
        let veco_base = state
            .config
            .integrations
            .veco
            .as_ref()
            .map(|v| v.url.as_str());
        let repo = normalize_git_repo(
            provider_arg,
            next_binding.as_deref(),
            next_url.as_deref(),
            veco_base,
        )
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        project.git_provider = repo.git_provider;
        project.repo_binding = Some(repo.repo_binding);
        project.repo_url = Some(repo.repo_url);
    }
    if let Some(ga) = body.git_account_id {
        project.git_account_id = ga.filter(|s| !s.trim().is_empty());
    }
    if let Some(sm) = body.storage_mode {
        project.storage_mode =
            validate_storage_mode(&sm).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    if let Some(gr) = body.git_ref {
        project.git_ref = validate_git_ref(&gr).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    if let Some(et) = body.enforce_transitions {
        project.enforce_transitions = if et { 1 } else { 0 };
    }
    if let Some(ard) = body.artifact_retention_days {
        if let Some(days) = ard
            && days < 1
        {
            return Err(ApiError::BadRequest(
                "artifact_retention_days must be >= 1 or null for forever".into(),
            ));
        }
        project.artifact_retention_days = ard;
    }
    if let Some(rcc) = body.require_checks_on_close {
        project.require_checks_on_close = if rcc { 1 } else { 0 };
    }
    if let Some(arch) = body.archived {
        project.archived_at = if arch { Some(now_iso()) } else { None };
    }
    project.updated_at = now_iso();

    sqlx::query(concat!(
        "UPDATE projects SET name = ?, description = ?, icon = ?, color = ?, visibility = ?, ",
        "git_provider = ?, git_account_id = ?, repo_binding = ?, repo_url = ?, storage_mode = ?, git_ref = ?, ",
        "enforce_transitions = ?, artifact_retention_days = ?, require_checks_on_close = ?, archived_at = ?, updated_at = ? WHERE id = ?"
    ))
    .bind(&project.name)
    .bind(&project.description)
    .bind(&project.icon)
    .bind(&project.color)
    .bind(&project.visibility)
    .bind(&project.git_provider)
    .bind(&project.git_account_id)
    .bind(&project.repo_binding)
    .bind(&project.repo_url)
    .bind(&project.storage_mode)
    .bind(&project.git_ref)
    .bind(project.enforce_transitions)
    .bind(project.artifact_retention_days)
    .bind(project.require_checks_on_close)
    .bind(&project.archived_at)
    .bind(&project.updated_at)
    .bind(&project.id)
    .execute(&state.pool)
    .await?;

    if project.storage_mode == "git" && project_has_bound_repo(&project) {
        let _ = commit_and_push_project_snapshot(
            &state.pool,
            &state.config.storage.local_dir,
            &state.config.integrations,
            &project,
            &principal.sub,
            &format!("desk: update project {}", project.key),
        )
        .await;
    }

    Ok(Json(project))
}

pub async fn get_project_git_state(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let summary = inspect_git_state(&state.config.storage.local_dir, &project)
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(
        serde_json::to_value(summary).unwrap_or_else(|_| json!({})),
    ))
}

pub async fn sync_project_git(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    require_bound_repo(&project)?;
    if project.storage_mode != "git" {
        return Err(ApiError::BadRequest(format!(
            "project {} uses local storage_mode; switch storage_mode to 'git' in Settings to sync {}",
            project.key, project.git_ref
        )));
    }
    let auth = resolve_project_git_auth(&state.pool, &state.config.integrations, &project).await;
    let res = sync_project_git_ref(
        &state.pool,
        &state.config.storage.local_dir,
        &project,
        auth.as_ref(),
        &principal.sub,
    )
    .await
    .map_err(|e| ApiError::BadRequest(format!("git sync failed: {e}")))?;
    Ok(Json(
        serde_json::to_value(res).unwrap_or_else(|_| json!({})),
    ))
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
    #[serde(default, deserialize_with = "deserialize_double_option")]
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
    if body.global {
        principal.require_admin()?;
    }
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
    let label: Label = sqlx::query_as(
        "SELECT * FROM labels WHERE id = ? AND (project_id = ? OR project_id IS NULL)",
    )
    .bind(&label_id)
    .bind(&project.id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::NotFound("label not found".into()))?;
    if label.project_id.is_none() {
        principal.require_admin()?;
    }
    sqlx::query("DELETE FROM labels WHERE id = ?")
        .bind(&label.id)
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

// --- Automation update ---

#[derive(Deserialize)]
pub struct UpdateAutomationBody {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub trigger_event: Option<String>,
    pub condition: Option<Value>,
    pub action_type: Option<String>,
    pub action: Option<Value>,
}

pub async fn update_automation(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, id)): Path<(String, String)>,
    Json(body): Json<UpdateAutomationBody>,
) -> ApiResult<Json<AutomationRule>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let mut rule: AutomationRule =
        sqlx::query_as("SELECT * FROM automation_rules WHERE id = ? AND project_id = ?")
            .bind(&id)
            .bind(&project.id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("automation rule not found".into()))?;
    if let Some(n) = body.name {
        rule.name = n.trim().to_owned();
    }
    if let Some(en) = body.enabled {
        rule.enabled = if en { 1 } else { 0 };
    }
    if let Some(tr) = body.trigger_event {
        rule.trigger_event = tr.trim().to_owned();
    }
    if let Some(c) = body.condition {
        rule.condition_json = c.to_string();
    }
    if let Some(at) = body.action_type {
        rule.action_type = at.trim().to_owned();
    }
    if let Some(a) = body.action {
        rule.action_json = a.to_string();
    }
    sqlx::query(
        "UPDATE automation_rules SET name = ?, enabled = ?, trigger_event = ?, condition_json = ?, action_type = ?, action_json = ? WHERE id = ?",
    )
    .bind(&rule.name)
    .bind(rule.enabled)
    .bind(&rule.trigger_event)
    .bind(&rule.condition_json)
    .bind(&rule.action_type)
    .bind(&rule.action_json)
    .bind(&rule.id)
    .execute(&state.pool)
    .await?;
    Ok(Json(rule))
}

// --- Workflow transitions ---

pub async fn list_transitions(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<WorkflowTransition>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows = sqlx::query_as(
        "SELECT * FROM workflow_transitions WHERE project_id = ? ORDER BY created_at ASC",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateTransitionBody {
    pub from_state_id: Option<String>,
    pub to_state_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub conditions: Value,
    #[serde(default)]
    pub validators: Value,
    #[serde(default)]
    pub post_functions: Value,
}

pub async fn create_transition(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateTransitionBody>,
) -> ApiResult<(StatusCode, Json<WorkflowTransition>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let tr = WorkflowTransition {
        id: Uuid::now_v7().to_string(),
        project_id: project.id,
        from_state_id: body.from_state_id.filter(|s| !s.trim().is_empty()),
        to_state_id: body.to_state_id,
        name: body.name.trim().to_owned(),
        conditions_json: if body.conditions.is_null() {
            "{}".into()
        } else {
            body.conditions.to_string()
        },
        validators_json: if body.validators.is_null() {
            "{}".into()
        } else {
            body.validators.to_string()
        },
        post_functions_json: if body.post_functions.is_null() {
            "{}".into()
        } else {
            body.post_functions.to_string()
        },
        created_at: now_iso(),
    };
    sqlx::query(
        "INSERT INTO workflow_transitions (id, project_id, from_state_id, to_state_id, name, conditions_json, validators_json, post_functions_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&tr.id)
    .bind(&tr.project_id)
    .bind(&tr.from_state_id)
    .bind(&tr.to_state_id)
    .bind(&tr.name)
    .bind(&tr.conditions_json)
    .bind(&tr.validators_json)
    .bind(&tr.post_functions_json)
    .bind(&tr.created_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(tr)))
}

pub async fn delete_transition(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    sqlx::query("DELETE FROM workflow_transitions WHERE id = ? AND project_id = ?")
        .bind(&id)
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": id })))
}

// --- Components ---

pub async fn list_components(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<Component>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows = sqlx::query_as("SELECT * FROM components WHERE project_id = ? ORDER BY name ASC")
        .bind(&project.id)
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateComponentBody {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub lead: Option<String>,
    #[serde(default = "default_assignee_mode")]
    pub default_assignee_mode: String,
}

fn default_assignee_mode() -> String {
    "project_default".into()
}

pub async fn create_component(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateComponentBody>,
) -> ApiResult<(StatusCode, Json<Component>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("component name is required".into()));
    }
    if !matches!(
        body.default_assignee_mode.as_str(),
        "project_default" | "component_lead" | "unassigned"
    ) {
        return Err(ApiError::BadRequest("invalid default_assignee_mode".into()));
    }
    let comp = Component {
        id: Uuid::now_v7().to_string(),
        project_id: project.id,
        name: name.to_owned(),
        description: body.description,
        lead: body.lead.filter(|s| !s.trim().is_empty()),
        default_assignee_mode: body.default_assignee_mode,
        created_at: now_iso(),
    };
    sqlx::query(
        "INSERT INTO components (id, project_id, name, description, lead, default_assignee_mode, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&comp.id)
    .bind(&comp.project_id)
    .bind(&comp.name)
    .bind(&comp.description)
    .bind(&comp.lead)
    .bind(&comp.default_assignee_mode)
    .bind(&comp.created_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(comp)))
}

pub async fn delete_component(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    sqlx::query("DELETE FROM components WHERE id = ? AND project_id = ?")
        .bind(&id)
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": id })))
}

// --- Project RBAC members ---

pub async fn list_members(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<ProjectMember>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows =
        sqlx::query_as("SELECT * FROM project_members WHERE project_id = ? ORDER BY principal ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct UpsertMemberBody {
    pub principal: String,
    #[serde(default = "default_user_kind")]
    pub principal_kind: String,
    #[serde(default = "default_member_role")]
    pub role: String,
}

fn default_user_kind() -> String {
    "user".into()
}
fn default_member_role() -> String {
    "member".into()
}

pub async fn upsert_member(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<UpsertMemberBody>,
) -> ApiResult<(StatusCode, Json<ProjectMember>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    let eff = principal
        .effective_project_perm(&state.pool, &project)
        .await;
    if !eff.admin {
        return Err(ApiError::Forbidden("project admin role required".into()));
    }
    if !matches!(body.principal_kind.as_str(), "user" | "group") {
        return Err(ApiError::BadRequest(
            "principal_kind must be user or group".into(),
        ));
    }
    if !matches!(
        body.role.as_str(),
        "viewer" | "reporter" | "member" | "maintainer" | "admin"
    ) {
        return Err(ApiError::BadRequest("invalid project role".into()));
    }
    let m = ProjectMember {
        project_id: project.id,
        principal: body.principal.trim().to_owned(),
        principal_kind: body.principal_kind,
        role: body.role,
        created_at: now_iso(),
    };
    sqlx::query(
        "INSERT INTO project_members (project_id, principal, principal_kind, role, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(project_id, principal, principal_kind) DO UPDATE SET role = excluded.role",
    )
    .bind(&m.project_id)
    .bind(&m.principal)
    .bind(&m.principal_kind)
    .bind(&m.role)
    .bind(&m.created_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(m)))
}

pub async fn delete_member(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, member_sub)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    let eff = principal
        .effective_project_perm(&state.pool, &project)
        .await;
    if !eff.admin {
        return Err(ApiError::Forbidden("project admin role required".into()));
    }
    sqlx::query("DELETE FROM project_members WHERE project_id = ? AND principal = ?")
        .bind(&project.id)
        .bind(&member_sub)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": member_sub })))
}

// --- SLA Policies ---

pub async fn list_sla_policies(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<SlaPolicy>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows = sqlx::query_as("SELECT * FROM sla_policies WHERE project_id = ? ORDER BY name ASC")
        .bind(&project.id)
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateSlaPolicyBody {
    pub name: String,
    #[serde(default)]
    pub match_dql: String,
    pub first_response_mins: Option<i64>,
    pub resolution_mins: Option<i64>,
    #[serde(default = "default_pause_cats")]
    pub pause_categories: Vec<String>,
}

fn default_pause_cats() -> Vec<String> {
    vec!["triage".into(), "canceled".into()]
}

pub async fn create_sla_policy(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateSlaPolicyBody>,
) -> ApiResult<(StatusCode, Json<SlaPolicy>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let pol = SlaPolicy {
        id: Uuid::now_v7().to_string(),
        project_id: project.id,
        name: body.name.trim().to_owned(),
        match_dql: body.match_dql.trim().to_owned(),
        first_response_mins: body.first_response_mins,
        resolution_mins: body.resolution_mins,
        pause_categories_json: serde_json::to_string(&body.pause_categories)
            .unwrap_or_else(|_| "[\"triage\",\"canceled\"]".into()),
        enabled: 1,
        created_at: now_iso(),
    };
    sqlx::query(
        "INSERT INTO sla_policies (id, project_id, name, match_dql, first_response_mins, resolution_mins, pause_categories_json, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
    )
    .bind(&pol.id)
    .bind(&pol.project_id)
    .bind(&pol.name)
    .bind(&pol.match_dql)
    .bind(pol.first_response_mins)
    .bind(pol.resolution_mins)
    .bind(&pol.pause_categories_json)
    .bind(&pol.created_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(pol)))
}

pub async fn delete_sla_policy(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    sqlx::query("DELETE FROM sla_policies WHERE id = ? AND project_id = ?")
        .bind(&id)
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": id })))
}

// --- Intake Forms ---

pub async fn list_intake_forms(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<IntakeForm>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let rows = sqlx::query_as("SELECT * FROM intake_forms WHERE project_id = ? ORDER BY title ASC")
        .bind(&project.id)
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateIntakeFormBody {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_task")]
    pub default_kind: String,
    #[serde(default = "default_medium")]
    pub default_priority: String,
    #[serde(default)]
    pub fields: Value,
    #[serde(default)]
    pub public_enabled: bool,
    #[serde(default = "default_true_bool")]
    pub require_auth: bool,
}

fn default_true_bool() -> bool {
    true
}

pub async fn create_intake_form(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateIntakeFormBody>,
) -> ApiResult<(StatusCode, Json<IntakeForm>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    let slug = slugify(&body.slug);
    if slug.is_empty() {
        return Err(ApiError::BadRequest("intake form slug is required".into()));
    }
    let kind =
        validate_kind(&body.default_kind).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let prio = validate_priority(&body.default_priority)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let form = IntakeForm {
        id: Uuid::now_v7().to_string(),
        project_id: project.id,
        slug,
        title: body.title.trim().to_owned(),
        description: body.description,
        default_kind: kind,
        default_priority: prio,
        fields_json: if body.fields.is_null() {
            "[]".into()
        } else {
            body.fields.to_string()
        },
        public_enabled: if body.public_enabled { 1 } else { 0 },
        require_auth: if body.require_auth { 1 } else { 0 },
        created_at: now_iso(),
    };
    sqlx::query(
        "INSERT INTO intake_forms (id, project_id, slug, title, description, default_kind, default_priority, fields_json, public_enabled, require_auth, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&form.id)
    .bind(&form.project_id)
    .bind(&form.slug)
    .bind(&form.title)
    .bind(&form.description)
    .bind(&form.default_kind)
    .bind(&form.default_priority)
    .bind(&form.fields_json)
    .bind(form.public_enabled)
    .bind(form.require_auth)
    .bind(&form.created_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(form)))
}

pub async fn delete_intake_form(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    sqlx::query("DELETE FROM intake_forms WHERE id = ? AND project_id = ?")
        .bind(&id)
        .bind(&project.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": id })))
}
