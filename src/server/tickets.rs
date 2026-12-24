use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::atomic::Ordering,
};

use axum::{
    Json,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::QueryBuilder;
use uuid::Uuid;

use crate::{
    db::models::{
        ActivityEntry, Attachment, ChecklistItem, CommentRow, CommentView, Component, CustomField,
        CustomFieldValue, DevLink, Label, ReactionSummary, TicketLinkView, TicketRow,
        TicketSummary, TicketTemplate, TicketVersionView, VerificationCheck, WorkflowState,
        Worklog,
    },
    domain::{
        automation::{AutomationContext, evaluate_rules},
        dql::{parse_dql, push_expr_sql, push_sort_sql},
        lexorank::{needs_rebalance, rank_between, rebalance_ranks},
        sla::{compute_sla_view, mark_first_response, sync_ticket_slas},
        transitions::{record_state_transition, validate_transition},
        workflow::{
            check_no_blocks_cycle, check_no_parent_cycle, extract_user_mentions, validate_kind,
            validate_link_kind, validate_priority,
        },
    },
    error::{ApiError, ApiResult},
    server::{
        deserialize_double_option,
        projects::{require_bound_repo, resolve_project},
        state::{AppState, now_iso},
    },
};

/// Resolves a ticket by current key (`HIVE-42`), UUID, or historical moved-key alias.
pub async fn resolve_ticket(state: &AppState, key_or_id: &str) -> ApiResult<TicketRow> {
    let trimmed = key_or_id.trim();
    let upper = trimmed.to_ascii_uppercase();
    if let Some(t) =
        sqlx::query_as::<_, TicketRow>("SELECT * FROM tickets WHERE upper(key_text) = ? OR id = ?")
            .bind(&upper)
            .bind(trimmed)
            .fetch_optional(&state.pool)
            .await?
    {
        return Ok(t);
    }
    if let Some(t) = sqlx::query_as::<_, TicketRow>(
        "SELECT t.* FROM tickets t JOIN ticket_key_aliases a ON a.ticket_id = t.id WHERE upper(a.old_key) = ?",
    )
    .bind(&upper)
    .fetch_optional(&state.pool)
    .await?
    {
        return Ok(t);
    }
    Err(ApiError::NotFound(format!(
        "ticket {key_or_id:?} not found"
    )))
}

async fn resolve_state_for_project(
    state: &AppState,
    project_id: &str,
    state_ref: Option<&str>,
) -> ApiResult<WorkflowState> {
    if let Some(raw) = state_ref {
        let lower = raw.trim().to_ascii_lowercase();
        let ws: Option<WorkflowState> = sqlx::query_as(
            "SELECT * FROM workflow_states WHERE project_id = ? AND (id = ? OR lower(slug) = ? OR lower(name) = ?)",
        )
        .bind(project_id)
        .bind(raw.trim())
        .bind(&lower)
        .bind(&lower)
        .fetch_optional(&state.pool)
        .await?;
        return ws.ok_or_else(|| ApiError::BadRequest(format!("unknown workflow state {raw:?}")));
    }
    sqlx::query_as::<_, WorkflowState>(
        "SELECT * FROM workflow_states WHERE project_id = ? ORDER BY is_default DESC, position ASC LIMIT 1",
    )
    .bind(project_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::BadRequest("project has no workflow states".into()))
}

fn validate_custom_field_value(cf: &CustomField, val: &Value) -> Result<(), ApiError> {
    if val.is_null() {
        if cf.required != 0 {
            return Err(ApiError::BadRequest(format!(
                "custom field '{}' is required",
                cf.name
            )));
        }
        return Ok(());
    }
    let opts: Vec<String> = serde_json::from_str(&cf.options_json).unwrap_or_default();
    match cf.field_type.as_str() {
        "text" | "date" | "user" | "url" => {
            if !val.is_string() {
                return Err(ApiError::BadRequest(format!(
                    "custom field '{}' expects a string",
                    cf.name
                )));
            }
        }
        "number" => {
            if !val.is_number() {
                return Err(ApiError::BadRequest(format!(
                    "custom field '{}' expects a number",
                    cf.name
                )));
            }
        }
        "bool" => {
            if !val.is_boolean() {
                return Err(ApiError::BadRequest(format!(
                    "custom field '{}' expects a boolean",
                    cf.name
                )));
            }
        }
        "select" => {
            let s = val.as_str().ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "custom field '{}' expects a string option",
                    cf.name
                ))
            })?;
            if !opts.is_empty() && !opts.iter().any(|o| o == s) {
                return Err(ApiError::BadRequest(format!(
                    "invalid option {s:?} for custom field '{}'",
                    cf.name
                )));
            }
        }
        "multi_select" => {
            let arr = val.as_array().ok_or_else(|| {
                ApiError::BadRequest(format!("custom field '{}' expects an array", cf.name))
            })?;
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    ApiError::BadRequest(format!(
                        "custom field '{}' array elements must be strings",
                        cf.name
                    ))
                })?;
                if !opts.is_empty() && !opts.iter().any(|o| o == s) {
                    return Err(ApiError::BadRequest(format!(
                        "invalid option {s:?} for custom field '{}'",
                        cf.name
                    )));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

async fn notify_watchers(
    state: &AppState,
    ticket: &TicketRow,
    kind: &str,
    actor: &str,
    title: &str,
    body: &str,
) {
    let subs: Vec<String> = sqlx::query_scalar("SELECT user_sub FROM watchers WHERE ticket_id = ?")
        .bind(&ticket.id)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
    for sub in subs {
        state
            .notify(
                &sub,
                Some(&ticket.id),
                Some(&ticket.key_text),
                kind,
                actor,
                title,
                body,
            )
            .await;
    }
}

pub async fn hydrate_summaries(
    state: &AppState,
    rows: Vec<TicketRow>,
) -> ApiResult<Vec<TicketSummary>> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut state_map: HashMap<String, WorkflowState> = HashMap::new();
    for r in &rows {
        if !state_map.contains_key(&r.state_id)
            && let Ok(ws) =
                sqlx::query_as::<_, WorkflowState>("SELECT * FROM workflow_states WHERE id = ?")
                    .bind(&r.state_id)
                    .fetch_one(&state.pool)
                    .await
        {
            state_map.insert(r.state_id.clone(), ws);
        }
    }

    let mut out = Vec::with_capacity(rows.len());
    for t in rows {
        let ws = state_map.get(&t.state_id);
        let labels: Vec<Label> = sqlx::query_as(
            "SELECT l.* FROM labels l JOIN ticket_labels tl ON tl.label_id = l.id WHERE tl.ticket_id = ? ORDER BY l.name ASC",
        )
        .bind(&t.id)
        .fetch_all(&state.pool)
        .await?;
        let components: Vec<Component> = sqlx::query_as(
            "SELECT c.* FROM components c JOIN ticket_components tc ON tc.component_id = c.id WHERE tc.ticket_id = ? ORDER BY c.name ASC",
        )
        .bind(&t.id)
        .fetch_all(&state.pool)
        .await?;
        let (sub_total, sub_done): (i64, i64) = sqlx::query_as(concat!(
            "SELECT COUNT(*), ",
            "COALESCE(SUM(CASE WHEN ws.category = 'completed' THEN 1 ELSE 0 END), 0) ",
            "FROM tickets c JOIN workflow_states ws ON ws.id = c.state_id WHERE c.parent_id = ?"
        ))
        .bind(&t.id)
        .fetch_one(&state.pool)
        .await?;
        let comment_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM comments WHERE ticket_id = ?")
                .bind(&t.id)
                .fetch_one(&state.pool)
                .await?;
        let watcher_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM watchers WHERE ticket_id = ?")
                .bind(&t.id)
                .fetch_one(&state.pool)
                .await?;
        let dev_links: Vec<DevLink> = sqlx::query_as(
            "SELECT * FROM dev_links WHERE ticket_id = ? ORDER BY updated_at DESC LIMIT 8",
        )
        .bind(&t.id)
        .fetch_all(&state.pool)
        .await?;
        let sla_status = compute_sla_view(&state.pool, &t.id).await;

        out.push(TicketSummary {
            state_name: ws
                .map(|w| w.name.clone())
                .unwrap_or_else(|| "Unknown".into()),
            state_slug: ws.map(|w| w.slug.clone()).unwrap_or_default(),
            state_category: ws
                .map(|w| w.category.clone())
                .unwrap_or_else(|| "backlog".into()),
            state_color: ws
                .map(|w| w.color.clone())
                .unwrap_or_else(|| "#64748b".into()),
            ticket: t,
            labels,
            components,
            subtask_total: sub_total,
            subtask_done: sub_done,
            comment_count,
            watcher_count,
            dev_links,
            sla_status,
        });
    }
    Ok(out)
}

#[derive(Deserialize)]
pub struct ListTicketsQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub include_archived: bool,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    200
}

pub async fn list_tickets(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ListTicketsQuery>,
) -> ApiResult<Json<Vec<TicketSummary>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let parsed = match q.q.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            parse_dql(raw).map_err(|e| ApiError::BadRequest(e.to_string()))?
        }
        _ => Default::default(),
    };

    let mut qb = QueryBuilder::new(
        "SELECT t.* FROM tickets t JOIN workflow_states ws ON ws.id = t.state_id WHERE 1=1",
    );
    if !q.include_archived {
        qb.push(" AND t.archived_at IS NULL");
    }
    if let Some(ref proj) = q.project {
        let p = resolve_project(&state, proj).await?;
        let eff = principal.effective_project_perm(&state.pool, &p).await;
        if !eff.read {
            return Err(ApiError::Forbidden(format!(
                "missing read permission for project {}",
                p.key
            )));
        }
        qb.push(" AND t.project_id = ");
        qb.push_bind(p.id);
    }
    if let Some(ref expr) = parsed.filter {
        qb.push(" AND ");
        push_expr_sql(&mut qb, expr, &principal.sub)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    push_sort_sql(&mut qb, &parsed.sort);
    let limit = q.limit.clamp(1, 500);
    let offset = q.offset.max(0);
    qb.push(" LIMIT ");
    qb.push_bind(limit);
    qb.push(" OFFSET ");
    qb.push_bind(offset);

    let rows: Vec<TicketRow> = qb.build_query_as().fetch_all(&state.pool).await?;
    let mut visible = Vec::with_capacity(rows.len());
    for r in rows {
        if principal.perm_for_project(&r.project_key).read
            && principal.can_view_ticket(&state.pool, &r).await
        {
            visible.push(r);
        }
    }
    let summaries = hydrate_summaries(&state, visible).await?;
    Ok(Json(summaries))
}

#[derive(Deserialize)]
pub struct CreateTicketBody {
    pub project: String,
    pub title: String,
    #[serde(default)]
    pub description_md: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub priority: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub cycle_id: Option<String>,
    #[serde(default)]
    pub milestone_id: Option<String>,
    #[serde(default)]
    pub estimate_points: Option<f64>,
    #[serde(default)]
    pub start_date: Option<String>,
    #[serde(default)]
    pub due_at: Option<String>,
    #[serde(default)]
    pub sla_breach_at: Option<String>,
    #[serde(default)]
    pub resolution: Option<String>,
    #[serde(default)]
    pub original_estimate_minutes: Option<i64>,
    #[serde(default)]
    pub security_level: Option<String>,
    #[serde(default)]
    pub security_acl: Vec<String>,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub components: Vec<String>,
    #[serde(default)]
    pub affects_versions: Vec<String>,
    #[serde(default)]
    pub fix_versions: Vec<String>,
    #[serde(default)]
    pub checklist: Vec<String>,
    #[serde(default)]
    pub custom_fields: BTreeMap<String, Value>,
}

pub async fn create_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateTicketBody>,
) -> ApiResult<(StatusCode, Json<TicketSummary>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &body.project).await?;
    let eff = principal
        .effective_project_perm(&state.pool, &project)
        .await;
    if !eff.write {
        return Err(ApiError::Forbidden(format!(
            "missing write permission for project {}",
            project.key
        )));
    }
    require_bound_repo(&project)?;
    let tpl: Option<TicketTemplate> = if let Some(ref tid) = body.template_id {
        sqlx::query_as(
            "SELECT * FROM ticket_templates WHERE project_id = ? AND (id = ? OR lower(name) = ?)",
        )
        .bind(&project.id)
        .bind(tid)
        .bind(tid.to_ascii_lowercase())
        .fetch_optional(&state.pool)
        .await?
    } else {
        None
    };

    let mut title = body.title.trim().to_owned();
    if let Some(ref t) = tpl
        && !t.title_prefix.is_empty()
        && !title.starts_with(&t.title_prefix)
    {
        title = format!("{}{}", t.title_prefix, title);
    }
    if title.is_empty() {
        return Err(ApiError::BadRequest("ticket title is required".into()));
    }

    let description_md = if body.description_md.is_empty() {
        tpl.as_ref().map(|t| t.body_md.clone()).unwrap_or_default()
    } else {
        body.description_md.clone()
    };
    let kind_raw = body
        .kind
        .as_deref()
        .or_else(|| tpl.as_ref().map(|t| t.kind.as_str()))
        .unwrap_or("task");
    let prio_raw = body
        .priority
        .as_deref()
        .or_else(|| tpl.as_ref().map(|t| t.priority.as_str()))
        .unwrap_or("medium");
    let kind = validate_kind(kind_raw).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let priority = validate_priority(prio_raw).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let ws = resolve_state_for_project(&state, &project.id, body.state.as_deref()).await?;

    let security_level = body
        .security_level
        .as_deref()
        .unwrap_or("default")
        .to_ascii_lowercase();
    if !matches!(security_level.as_str(), "default" | "restricted") {
        return Err(ApiError::BadRequest(
            "security_level must be default or restricted".into(),
        ));
    }

    // Validate custom fields against project definitions.
    let project_fields: Vec<CustomField> =
        sqlx::query_as("SELECT * FROM custom_fields WHERE project_id = ? ORDER BY position ASC")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;
    for cf in &project_fields {
        let provided = body
            .custom_fields
            .get(&cf.slug)
            .or_else(|| body.custom_fields.get(&cf.id));
        if let Some(val) = provided {
            validate_custom_field_value(cf, val)?;
        } else if cf.required != 0 {
            return Err(ApiError::BadRequest(format!(
                "required custom field '{}' ({}) is missing",
                cf.name, cf.slug
            )));
        }
    }

    // Resolve components & optional auto-lead assignment.
    let mut resolved_components: Vec<Component> = Vec::new();
    for cref in &body.components {
        if let Some(c) = sqlx::query_as::<_, Component>(
            "SELECT * FROM components WHERE project_id = ? AND (id = ? OR lower(name) = ?)",
        )
        .bind(&project.id)
        .bind(cref)
        .bind(cref.to_ascii_lowercase())
        .fetch_optional(&state.pool)
        .await?
        {
            resolved_components.push(c);
        }
    }
    let mut assignee = body.assignee.filter(|s| !s.trim().is_empty());
    if assignee.is_none() {
        for c in &resolved_components {
            if c.default_assignee_mode == "component_lead"
                && let Some(ref lead) = c.lead
            {
                assignee = Some(lead.clone());
                break;
            }
        }
    }

    let parent_id = if let Some(ref p_ref) = body.parent {
        Some(resolve_ticket(&state, p_ref).await?.id)
    } else {
        None
    };

    let last_rank: Option<String> = sqlx::query_scalar(
        "SELECT board_rank FROM tickets WHERE project_id = ? AND state_id = ? ORDER BY board_rank DESC LIMIT 1",
    )
    .bind(&project.id)
    .bind(&ws.id)
    .fetch_optional(&state.pool)
    .await?;
    let board_rank = rank_between(last_rank.as_deref(), None);

    let now = now_iso();
    let completed_at = if ws.category == "completed" {
        Some(now.clone())
    } else {
        None
    };

    let mut labels = body.labels.clone();
    if let Some(ref t) = tpl
        && let Ok(tpl_lbls) = serde_json::from_str::<Vec<String>>(&t.labels_json)
    {
        for l in tpl_lbls {
            if !labels.iter().any(|x| x.eq_ignore_ascii_case(&l)) {
                labels.push(l);
            }
        }
    }
    let mut checklist = body.checklist.clone();
    if checklist.is_empty()
        && let Some(ref t) = tpl
        && let Ok(tpl_chk) = serde_json::from_str::<Vec<String>>(&t.checklist_json)
    {
        checklist = tpl_chk;
    }

    let mut tx = state.pool.begin().await?;
    let next_num: i64 = sqlx::query_scalar(
        "UPDATE projects SET next_issue_number = next_issue_number + 1, updated_at = ? WHERE id = ? RETURNING next_issue_number - 1",
    )
    .bind(&now)
    .bind(&project.id)
    .fetch_one(&mut *tx)
    .await?;

    let key_text = format!("{}-{next_num}", project.key);
    let ticket_id = Uuid::now_v7().to_string();
    let ticket = TicketRow {
        id: ticket_id.clone(),
        project_id: project.id.clone(),
        project_key: project.key.clone(),
        number: next_num,
        key_text: key_text.clone(),
        kind,
        title,
        description_md,
        state_id: ws.id.clone(),
        priority,
        assignee,
        reporter: principal.sub.clone(),
        parent_id,
        plan_id: None,
        plan_slug: None,
        plan_local_id: None,
        goal_text: None,
        wave_index: None,
        target_files_json: "[]".into(),
        conflict_group: None,
        acceptance_json: "[]".into(),
        close_reason: None,
        claimed_by: None,
        claim_agent_id: None,
        claim_branch: None,
        claimed_at: None,
        claim_expires_at: None,
        cycle_id: body.cycle_id.filter(|s| !s.trim().is_empty()),
        milestone_id: body.milestone_id.filter(|s| !s.trim().is_empty()),
        estimate_points: body.estimate_points,
        start_date: body.start_date.filter(|s| !s.trim().is_empty()),
        due_at: body.due_at.filter(|s| !s.trim().is_empty()),
        sla_breach_at: body.sla_breach_at.filter(|s| !s.trim().is_empty()),
        snoozed_until: None,
        resolution: body.resolution.filter(|s| !s.trim().is_empty()),
        original_estimate_minutes: body.original_estimate_minutes,
        remaining_estimate_minutes: body.original_estimate_minutes,
        security_level,
        board_rank,
        archived_at: None,
        created_at: now.clone(),
        updated_at: now.clone(),
        completed_at,
    };

    sqlx::query(concat!(
        "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, description_md, ",
        "state_id, priority, assignee, reporter, parent_id, cycle_id, milestone_id, estimate_points, ",
        "start_date, due_at, sla_breach_at, resolution, original_estimate_minutes, remaining_estimate_minutes, ",
        "security_level, board_rank, created_at, updated_at, completed_at) ",
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ))
    .bind(&ticket.id)
    .bind(&ticket.project_id)
    .bind(&ticket.project_key)
    .bind(ticket.number)
    .bind(&ticket.key_text)
    .bind(&ticket.kind)
    .bind(&ticket.title)
    .bind(&ticket.description_md)
    .bind(&ticket.state_id)
    .bind(&ticket.priority)
    .bind(&ticket.assignee)
    .bind(&ticket.reporter)
    .bind(&ticket.parent_id)
    .bind(&ticket.cycle_id)
    .bind(&ticket.milestone_id)
    .bind(ticket.estimate_points)
    .bind(&ticket.start_date)
    .bind(&ticket.due_at)
    .bind(&ticket.sla_breach_at)
    .bind(&ticket.resolution)
    .bind(ticket.original_estimate_minutes)
    .bind(ticket.remaining_estimate_minutes)
    .bind(&ticket.security_level)
    .bind(&ticket.board_rank)
    .bind(&ticket.created_at)
    .bind(&ticket.updated_at)
    .bind(&ticket.completed_at)
    .execute(&mut *tx)
    .await?;

    // Auto-watch reporter & assignee.
    sqlx::query(
        "INSERT OR IGNORE INTO watchers (ticket_id, user_sub, created_at) VALUES (?, ?, ?)",
    )
    .bind(&ticket.id)
    .bind(&ticket.reporter)
    .bind(&now)
    .execute(&mut *tx)
    .await?;
    if let Some(ref a) = ticket.assignee {
        sqlx::query(
            "INSERT OR IGNORE INTO watchers (ticket_id, user_sub, created_at) VALUES (?, ?, ?)",
        )
        .bind(&ticket.id)
        .bind(a)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
    }

    for sub in &body.security_acl {
        if !sub.trim().is_empty() {
            sqlx::query(
                "INSERT OR IGNORE INTO ticket_security_acl (ticket_id, principal, principal_kind) VALUES (?, ?, 'user')",
            )
            .bind(&ticket.id)
            .bind(sub.trim())
            .execute(&mut *tx)
            .await?;
        }
    }

    for lbl_ref in &labels {
        let lbl_id: Option<String> = sqlx::query_scalar(
            "SELECT id FROM labels WHERE (project_id = ? OR project_id IS NULL) AND (id = ? OR lower(name) = ?)",
        )
        .bind(&project.id)
        .bind(lbl_ref)
        .bind(lbl_ref.to_ascii_lowercase())
        .fetch_optional(&mut *tx)
        .await?;
        let lid = match lbl_id {
            Some(id) => id,
            None => {
                let new_id = Uuid::now_v7().to_string();
                sqlx::query("INSERT INTO labels (id, project_id, name, color, description) VALUES (?, ?, ?, '#64748b', '')")
                    .bind(&new_id)
                    .bind(&project.id)
                    .bind(lbl_ref.trim())
                    .execute(&mut *tx)
                    .await?;
                new_id
            }
        };
        sqlx::query("INSERT OR IGNORE INTO ticket_labels (ticket_id, label_id) VALUES (?, ?)")
            .bind(&ticket.id)
            .bind(&lid)
            .execute(&mut *tx)
            .await?;
    }

    for c in &resolved_components {
        sqlx::query(
            "INSERT OR IGNORE INTO ticket_components (ticket_id, component_id) VALUES (?, ?)",
        )
        .bind(&ticket.id)
        .bind(&c.id)
        .execute(&mut *tx)
        .await?;
    }

    for mid in &body.affects_versions {
        let _ = sqlx::query(
            "INSERT OR IGNORE INTO ticket_versions (ticket_id, milestone_id, relation) VALUES (?, ?, 'affects')",
        )
        .bind(&ticket.id)
        .bind(mid)
        .execute(&mut *tx)
        .await;
    }
    for mid in &body.fix_versions {
        let _ = sqlx::query(
            "INSERT OR IGNORE INTO ticket_versions (ticket_id, milestone_id, relation) VALUES (?, ?, 'fix')",
        )
        .bind(&ticket.id)
        .bind(mid)
        .execute(&mut *tx)
        .await;
    }

    for (idx, item) in checklist.iter().enumerate() {
        if !item.trim().is_empty() {
            sqlx::query(
                "INSERT INTO ticket_checklists (id, ticket_id, text, done, position, created_at) VALUES (?, ?, ?, 0, ?, ?)",
            )
            .bind(Uuid::now_v7().to_string())
            .bind(&ticket.id)
            .bind(item.trim())
            .bind(idx as i64)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }
    }

    for cf in &project_fields {
        if let Some(val) = body
            .custom_fields
            .get(&cf.slug)
            .or_else(|| body.custom_fields.get(&cf.id))
        {
            sqlx::query(
                "INSERT INTO ticket_custom_values (ticket_id, field_id, value_json) VALUES (?, ?, ?) ON CONFLICT(ticket_id, field_id) DO UPDATE SET value_json = excluded.value_json",
            )
            .bind(&ticket.id)
            .bind(&cf.id)
            .bind(val.to_string())
            .execute(&mut *tx)
            .await?;
        }
    }

    tx.commit().await?;

    state
        .metrics
        .tickets_created_total
        .fetch_add(1, Ordering::Relaxed);
    record_state_transition(
        &state.pool,
        &ticket.id,
        &project.id,
        None,
        &ws,
        &principal.sub,
    )
    .await;
    sync_ticket_slas(&state.pool, &ticket, &ws.category).await;
    let _ = evaluate_rules(
        &state.pool,
        "ticket.created",
        &ticket,
        &AutomationContext::default(),
        0,
    )
    .await;

    state
        .record_activity(
            &project.id,
            Some(&ticket.id),
            &principal.sub,
            "ticket.created",
            json!({ "key": ticket.key_text, "title": ticket.title }),
        )
        .await;

    if let Some(ref assignee) = ticket.assignee {
        state
            .notify(
                assignee,
                Some(&ticket.id),
                Some(&ticket.key_text),
                "assigned",
                &principal.sub,
                &format!("Assigned {}", ticket.key_text),
                &ticket.title,
            )
            .await;
    }
    for mentioned in extract_user_mentions(&ticket.description_md) {
        state
            .notify(
                &mentioned,
                Some(&ticket.id),
                Some(&ticket.key_text),
                "mention",
                &principal.sub,
                &format!("Mentioned in {}", ticket.key_text),
                &ticket.title,
            )
            .await;
    }

    let refreshed = resolve_ticket(&state, &ticket.id).await?;
    let summary = hydrate_summaries(&state, vec![refreshed])
        .await?
        .pop()
        .unwrap();
    state.emit_and_dispatch(
        "ticket.created",
        Some(project.id),
        Some(project.key),
        Some(summary.ticket.key_text.clone()),
        &principal.sub,
        json!({ "ticket": summary }),
    );
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn load_ticket_detail(state: &AppState, ticket: TicketRow) -> ApiResult<Value> {
    let summary = hydrate_summaries(state, vec![ticket.clone()])
        .await?
        .pop()
        .unwrap();
    let subtasks: Vec<TicketRow> = sqlx::query_as(
        "SELECT * FROM tickets WHERE parent_id = ? AND archived_at IS NULL ORDER BY board_rank ASC, number ASC",
    )
    .bind(&ticket.id)
    .fetch_all(&state.pool)
    .await?;
    let subtask_summaries = hydrate_summaries(state, subtasks).await?;
    let parent: Option<TicketRow> = if let Some(ref pid) = ticket.parent_id {
        sqlx::query_as("SELECT * FROM tickets WHERE id = ?")
            .bind(pid)
            .fetch_optional(&state.pool)
            .await?
    } else {
        None
    };
    let checklist: Vec<ChecklistItem> =
        sqlx::query_as("SELECT * FROM ticket_checklists WHERE ticket_id = ? ORDER BY position ASC")
            .bind(&ticket.id)
            .fetch_all(&state.pool)
            .await?;
    let comments = load_comments(state, &ticket.id).await?;
    let links = load_ticket_links(state, &ticket.id).await?;
    let attachments: Vec<Attachment> =
        sqlx::query_as("SELECT * FROM attachments WHERE ticket_id = ? ORDER BY created_at DESC")
            .bind(&ticket.id)
            .fetch_all(&state.pool)
            .await?;
    let dev_links: Vec<DevLink> =
        sqlx::query_as("SELECT * FROM dev_links WHERE ticket_id = ? ORDER BY updated_at DESC")
            .bind(&ticket.id)
            .fetch_all(&state.pool)
            .await?;
    let worklogs: Vec<Worklog> =
        sqlx::query_as("SELECT * FROM worklogs WHERE ticket_id = ? ORDER BY logged_at DESC")
            .bind(&ticket.id)
            .fetch_all(&state.pool)
            .await?;
    let logged_minutes_total: i64 = worklogs.iter().map(|w| w.minutes).sum();
    let watchers: Vec<String> = sqlx::query_scalar(
        "SELECT user_sub FROM watchers WHERE ticket_id = ? ORDER BY created_at ASC",
    )
    .bind(&ticket.id)
    .fetch_all(&state.pool)
    .await?;
    let versions_raw: Vec<(String, String, String, Option<String>)> = sqlx::query_as(concat!(
        "SELECT m.id, m.name, tv.relation, m.bank_version ",
        "FROM ticket_versions tv JOIN milestones m ON m.id = tv.milestone_id ",
        "WHERE tv.ticket_id = ? ORDER BY m.name ASC"
    ))
    .bind(&ticket.id)
    .fetch_all(&state.pool)
    .await?;
    let versions: Vec<TicketVersionView> = versions_raw
        .into_iter()
        .map(
            |(milestone_id, name, relation, bank_version)| TicketVersionView {
                milestone_id,
                name,
                relation,
                bank_version,
            },
        )
        .collect();
    let custom_values = load_custom_values(state, &ticket.id).await?;
    let _ =
        crate::server::checks::evaluate_artifact_checks_for_ticket(&state.pool, &ticket.id).await;
    let checks: Vec<VerificationCheck> = sqlx::query_as(
        "SELECT * FROM verification_checks WHERE ticket_id = ? ORDER BY created_at ASC",
    )
    .bind(&ticket.id)
    .fetch_all(&state.pool)
    .await?;
    let activity: Vec<ActivityEntry> = sqlx::query_as(
        "SELECT * FROM activity_log WHERE ticket_id = ? ORDER BY created_at DESC LIMIT 80",
    )
    .bind(&ticket.id)
    .fetch_all(&state.pool)
    .await?;

    Ok(json!({
        "ticket": summary,
        "parent": parent,
        "subtasks": subtask_summaries,
        "checklist": checklist,
        "checks": checks,
        "comments": comments,
        "links": links,
        "attachments": attachments,
        "dev_links": dev_links,
        "worklogs": worklogs,
        "logged_minutes_total": logged_minutes_total,
        "watchers": watchers,
        "versions": versions,
        "custom_fields": custom_values,
        "activity": activity,
    }))
}

async fn load_comments(state: &AppState, ticket_id: &str) -> ApiResult<Vec<CommentView>> {
    let rows: Vec<CommentRow> =
        sqlx::query_as("SELECT * FROM comments WHERE ticket_id = ? ORDER BY created_at ASC")
            .bind(ticket_id)
            .fetch_all(&state.pool)
            .await?;
    let mut out = Vec::with_capacity(rows.len());
    for c in rows {
        let react_rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT emoji, user_sub FROM comment_reactions WHERE comment_id = ? ORDER BY created_at ASC",
        )
        .bind(&c.id)
        .fetch_all(&state.pool)
        .await?;
        let mut by_emoji: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (emoji, user) in react_rows {
            by_emoji.entry(emoji).or_default().push(user);
        }
        let reactions = by_emoji
            .into_iter()
            .map(|(emoji, users)| ReactionSummary {
                count: users.len() as i64,
                emoji,
                users,
            })
            .collect();
        out.push(CommentView {
            comment: c,
            reactions,
        });
    }
    Ok(out)
}

type LinkRowTuple = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
);

async fn load_ticket_links(state: &AppState, ticket_id: &str) -> ApiResult<Vec<TicketLinkView>> {
    let outgoing: Vec<LinkRowTuple> = sqlx::query_as(concat!(
        "SELECT tl.id, tl.kind, t.id, t.key_text, t.title, ws.category, tl.created_by, tl.created_at ",
        "FROM ticket_links tl JOIN tickets t ON t.id = tl.target_ticket_id ",
        "JOIN workflow_states ws ON ws.id = t.state_id WHERE tl.source_ticket_id = ?"
    ))
    .bind(ticket_id)
    .fetch_all(&state.pool)
    .await?;
    let incoming: Vec<LinkRowTuple> = sqlx::query_as(concat!(
        "SELECT tl.id, tl.kind, t.id, t.key_text, t.title, ws.category, tl.created_by, tl.created_at ",
        "FROM ticket_links tl JOIN tickets t ON t.id = tl.source_ticket_id ",
        "JOIN workflow_states ws ON ws.id = t.state_id WHERE tl.target_ticket_id = ?"
    ))
    .bind(ticket_id)
    .fetch_all(&state.pool)
    .await?;

    let mut out = Vec::new();
    for (id, kind, peer_id, peer_key, peer_title, peer_cat, by, at) in outgoing {
        out.push(TicketLinkView {
            id,
            kind,
            direction: "outgoing".into(),
            peer_id,
            peer_key,
            peer_title,
            peer_state_category: peer_cat,
            created_by: by,
            created_at: at,
        });
    }
    for (id, kind, peer_id, peer_key, peer_title, peer_cat, by, at) in incoming {
        let inv = match kind.as_str() {
            "blocks" => "blocked_by".to_owned(),
            "duplicates" => "duplicated_by".to_owned(),
            other => other.to_owned(),
        };
        out.push(TicketLinkView {
            id,
            kind: inv,
            direction: "incoming".into(),
            peer_id,
            peer_key,
            peer_title,
            peer_state_category: peer_cat,
            created_by: by,
            created_at: at,
        });
    }
    Ok(out)
}

async fn load_custom_values(state: &AppState, ticket_id: &str) -> ApiResult<Vec<CustomFieldValue>> {
    let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(concat!(
        "SELECT cf.id, cf.slug, cf.name, cf.field_type, tcv.value_json ",
        "FROM ticket_custom_values tcv JOIN custom_fields cf ON cf.id = tcv.field_id ",
        "WHERE tcv.ticket_id = ? ORDER BY cf.position ASC"
    ))
    .bind(ticket_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(field_id, slug, name, field_type, vj)| CustomFieldValue {
            field_id,
            slug,
            name,
            field_type,
            value: serde_json::from_str(&vj).unwrap_or(Value::Null),
        })
        .collect())
}

pub async fn get_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }
    Ok(Json(load_ticket_detail(&state, ticket).await?))
}

pub async fn get_ticket_context(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let detail = load_ticket_detail(&state, ticket.clone()).await?;
    let branch_slug: String = ticket
        .title
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .take(6)
        .collect::<Vec<_>>()
        .join("-");
    let branch = format!(
        "{}/{}-{}",
        principal.sub,
        ticket.key_text.to_ascii_lowercase(),
        branch_slug
    );
    Ok(Json(json!({
        "key": ticket.key_text,
        "git_branch_suggestion": branch,
        "git_checkout_cmd": format!("git checkout -b {branch}"),
        "jj_new_cmd": format!("jj new -m \"{}: {}\"", ticket.key_text, ticket.title),
        "detail": detail,
    })))
}

#[derive(Deserialize)]
pub struct UpdateTicketBody {
    pub title: Option<String>,
    pub description_md: Option<String>,
    pub kind: Option<String>,
    pub priority: Option<String>,
    pub state: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub assignee: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub parent: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub cycle_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub milestone_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub estimate_points: Option<Option<f64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub start_date: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub due_at: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub sla_breach_at: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub resolution: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub original_estimate_minutes: Option<Option<i64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub remaining_estimate_minutes: Option<Option<i64>>,
    pub security_level: Option<String>,
    pub security_acl: Option<Vec<String>>,
    pub archived: Option<bool>,
    pub labels: Option<Vec<String>>,
    pub components: Option<Vec<String>>,
    pub affects_versions: Option<Vec<String>>,
    pub fix_versions: Option<Vec<String>>,
    pub custom_fields: Option<BTreeMap<String, Value>>,
}

pub async fn update_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<UpdateTicketBody>,
) -> ApiResult<Json<TicketSummary>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let mut ticket = resolve_ticket(&state, &key).await?;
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
    require_bound_repo(&project)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let mut changes = serde_json::Map::new();
    let old_assignee = ticket.assignee.clone();
    let mut transitioned_from_to: Option<(WorkflowState, WorkflowState)> = None;

    if let Some(t) = body.title {
        let trimmed = t.trim();
        if trimmed.is_empty() {
            return Err(ApiError::BadRequest("ticket title cannot be empty".into()));
        }
        ticket.title = trimmed.to_owned();
        changes.insert("title".into(), json!(ticket.title));
    }
    if let Some(d) = body.description_md {
        ticket.description_md = d;
        changes.insert("description_md".into(), json!("updated"));
    }
    if let Some(k) = body.kind {
        ticket.kind = validate_kind(&k).map_err(|e| ApiError::BadRequest(e.to_string()))?;
        changes.insert("kind".into(), json!(ticket.kind));
    }
    if let Some(p) = body.priority {
        ticket.priority = validate_priority(&p).map_err(|e| ApiError::BadRequest(e.to_string()))?;
        changes.insert("priority".into(), json!(ticket.priority));
    }
    if let Some(res) = body.resolution {
        ticket.resolution = res.filter(|s| !s.trim().is_empty());
        changes.insert("resolution".into(), json!(ticket.resolution));
    }
    if let Some(ref s) = body.state {
        let from_ws: WorkflowState = sqlx::query_as("SELECT * FROM workflow_states WHERE id = ?")
            .bind(&ticket.state_id)
            .fetch_one(&state.pool)
            .await?;
        let to_ws = resolve_state_for_project(&state, &ticket.project_id, Some(s)).await?;
        let post = validate_transition(
            &state.pool,
            &project,
            &ticket,
            &from_ws,
            &to_ws,
            &principal,
            ticket.resolution.as_deref(),
        )
        .await?;
        if to_ws.category == "completed"
            && from_ws.category != "completed"
            && project.require_checks_on_close != 0
        {
            crate::server::checks::ensure_required_checks_passed(&state.pool, &ticket.id).await?;
        }
        if let Some(res) = post.set_resolution {
            ticket.resolution = res;
        }
        if let Some(a) = post.set_assignee {
            ticket.assignee = a;
        }
        ticket.state_id = to_ws.id.clone();
        ticket.completed_at = if to_ws.category == "completed" {
            Some(now_iso())
        } else {
            None
        };
        changes.insert("state".into(), json!(to_ws.slug));
        transitioned_from_to = Some((from_ws, to_ws));
    }
    if let Some(a) = body.assignee {
        ticket.assignee = a.filter(|s| !s.trim().is_empty());
        changes.insert("assignee".into(), json!(ticket.assignee));
    }
    if let Some(parent_opt) = body.parent {
        ticket.parent_id = match parent_opt.filter(|s| !s.trim().is_empty()) {
            Some(p_ref) => {
                let parent = resolve_ticket(&state, &p_ref).await?;
                check_no_parent_cycle(&state.pool, &ticket.id, &parent.id)
                    .await
                    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
                Some(parent.id)
            }
            None => None,
        };
        changes.insert("parent_id".into(), json!(ticket.parent_id));
    }
    if let Some(c) = body.cycle_id {
        ticket.cycle_id = c.filter(|s| !s.trim().is_empty());
        changes.insert("cycle_id".into(), json!(ticket.cycle_id));
    }
    if let Some(m) = body.milestone_id {
        ticket.milestone_id = m.filter(|s| !s.trim().is_empty());
        changes.insert("milestone_id".into(), json!(ticket.milestone_id));
    }
    if let Some(e) = body.estimate_points {
        ticket.estimate_points = e;
        changes.insert("estimate_points".into(), json!(ticket.estimate_points));
    }
    if let Some(sd) = body.start_date {
        ticket.start_date = sd.filter(|s| !s.trim().is_empty());
    }
    if let Some(d) = body.due_at {
        ticket.due_at = d.filter(|s| !s.trim().is_empty());
    }
    if let Some(s) = body.sla_breach_at {
        ticket.sla_breach_at = s.filter(|v| !v.trim().is_empty());
    }
    if let Some(orig) = body.original_estimate_minutes {
        ticket.original_estimate_minutes = orig;
        if ticket.remaining_estimate_minutes.is_none() {
            ticket.remaining_estimate_minutes = orig;
        }
    }
    if let Some(rem) = body.remaining_estimate_minutes {
        ticket.remaining_estimate_minutes = rem;
    }
    if let Some(sec) = body.security_level {
        let lower = sec.to_ascii_lowercase();
        if !matches!(lower.as_str(), "default" | "restricted") {
            return Err(ApiError::BadRequest(
                "security_level must be default or restricted".into(),
            ));
        }
        ticket.security_level = lower;
    }
    if let Some(arch) = body.archived {
        ticket.archived_at = if arch { Some(now_iso()) } else { None };
    }
    ticket.updated_at = now_iso();

    if let Some(ref cfs) = body.custom_fields {
        let project_fields: Vec<CustomField> =
            sqlx::query_as("SELECT * FROM custom_fields WHERE project_id = ?")
                .bind(&ticket.project_id)
                .fetch_all(&state.pool)
                .await?;
        for (slug, val) in cfs {
            if let Some(cf) = project_fields
                .iter()
                .find(|f| &f.slug == slug || &f.id == slug)
            {
                validate_custom_field_value(cf, val)?;
                sqlx::query(
                    "INSERT INTO ticket_custom_values (ticket_id, field_id, value_json) VALUES (?, ?, ?) ON CONFLICT(ticket_id, field_id) DO UPDATE SET value_json = excluded.value_json",
                )
                .bind(&ticket.id)
                .bind(&cf.id)
                .bind(val.to_string())
                .execute(&state.pool)
                .await?;
            }
        }
    }

    sqlx::query(concat!(
        "UPDATE tickets SET title = ?, description_md = ?, kind = ?, priority = ?, state_id = ?, ",
        "assignee = ?, parent_id = ?, cycle_id = ?, milestone_id = ?, estimate_points = ?, ",
        "start_date = ?, due_at = ?, sla_breach_at = ?, resolution = ?, original_estimate_minutes = ?, ",
        "remaining_estimate_minutes = ?, security_level = ?, archived_at = ?, updated_at = ?, completed_at = ? WHERE id = ?"
    ))
    .bind(&ticket.title)
    .bind(&ticket.description_md)
    .bind(&ticket.kind)
    .bind(&ticket.priority)
    .bind(&ticket.state_id)
    .bind(&ticket.assignee)
    .bind(&ticket.parent_id)
    .bind(&ticket.cycle_id)
    .bind(&ticket.milestone_id)
    .bind(ticket.estimate_points)
    .bind(&ticket.start_date)
    .bind(&ticket.due_at)
    .bind(&ticket.sla_breach_at)
    .bind(&ticket.resolution)
    .bind(ticket.original_estimate_minutes)
    .bind(ticket.remaining_estimate_minutes)
    .bind(&ticket.security_level)
    .bind(&ticket.archived_at)
    .bind(&ticket.updated_at)
    .bind(&ticket.completed_at)
    .bind(&ticket.id)
    .execute(&state.pool)
    .await?;

    if let Some(acl) = body.security_acl {
        sqlx::query("DELETE FROM ticket_security_acl WHERE ticket_id = ?")
            .bind(&ticket.id)
            .execute(&state.pool)
            .await?;
        for sub in acl {
            if !sub.trim().is_empty() {
                sqlx::query(
                    "INSERT OR IGNORE INTO ticket_security_acl (ticket_id, principal, principal_kind) VALUES (?, ?, 'user')",
                )
                .bind(&ticket.id)
                .bind(sub.trim())
                .execute(&state.pool)
                .await?;
            }
        }
    }

    if let Some(labels) = body.labels {
        sqlx::query("DELETE FROM ticket_labels WHERE ticket_id = ?")
            .bind(&ticket.id)
            .execute(&state.pool)
            .await?;
        for lbl_ref in labels {
            let lbl_id: Option<String> = sqlx::query_scalar(
                "SELECT id FROM labels WHERE (project_id = ? OR project_id IS NULL) AND (id = ? OR lower(name) = ?)",
            )
            .bind(&ticket.project_id)
            .bind(&lbl_ref)
            .bind(lbl_ref.to_ascii_lowercase())
            .fetch_optional(&state.pool)
            .await?;
            let lid = match lbl_id {
                Some(id) => id,
                None => {
                    let new_id = Uuid::now_v7().to_string();
                    sqlx::query("INSERT INTO labels (id, project_id, name, color, description) VALUES (?, ?, ?, '#64748b', '')")
                        .bind(&new_id)
                        .bind(&ticket.project_id)
                        .bind(lbl_ref.trim())
                        .execute(&state.pool)
                        .await?;
                    new_id
                }
            };
            sqlx::query("INSERT OR IGNORE INTO ticket_labels (ticket_id, label_id) VALUES (?, ?)")
                .bind(&ticket.id)
                .bind(&lid)
                .execute(&state.pool)
                .await?;
        }
    }

    if let Some(comps) = body.components {
        sqlx::query("DELETE FROM ticket_components WHERE ticket_id = ?")
            .bind(&ticket.id)
            .execute(&state.pool)
            .await?;
        for cref in comps {
            if let Some(cid) = sqlx::query_scalar::<_, String>(
                "SELECT id FROM components WHERE project_id = ? AND (id = ? OR lower(name) = ?)",
            )
            .bind(&ticket.project_id)
            .bind(&cref)
            .bind(cref.to_ascii_lowercase())
            .fetch_optional(&state.pool)
            .await?
            {
                sqlx::query(
                    "INSERT OR IGNORE INTO ticket_components (ticket_id, component_id) VALUES (?, ?)",
                )
                .bind(&ticket.id)
                .bind(&cid)
                .execute(&state.pool)
                .await?;
            }
        }
    }

    if let Some(aff) = body.affects_versions {
        sqlx::query("DELETE FROM ticket_versions WHERE ticket_id = ? AND relation = 'affects'")
            .bind(&ticket.id)
            .execute(&state.pool)
            .await?;
        for mid in aff {
            let _ = sqlx::query(
                "INSERT OR IGNORE INTO ticket_versions (ticket_id, milestone_id, relation) VALUES (?, ?, 'affects')",
            )
            .bind(&ticket.id)
            .bind(&mid)
            .execute(&state.pool)
            .await;
        }
    }
    if let Some(fix) = body.fix_versions {
        sqlx::query("DELETE FROM ticket_versions WHERE ticket_id = ? AND relation = 'fix'")
            .bind(&ticket.id)
            .execute(&state.pool)
            .await?;
        for mid in fix {
            let _ = sqlx::query(
                "INSERT OR IGNORE INTO ticket_versions (ticket_id, milestone_id, relation) VALUES (?, ?, 'fix')",
            )
            .bind(&ticket.id)
            .bind(&mid)
            .execute(&state.pool)
            .await;
        }
    }

    if let Some((from_ws, to_ws)) = transitioned_from_to {
        record_state_transition(
            &state.pool,
            &ticket.id,
            &ticket.project_id,
            Some(&from_ws),
            &to_ws,
            &principal.sub,
        )
        .await;
        sync_ticket_slas(&state.pool, &ticket, &to_ws.category).await;
    } else if let Ok(ws) =
        sqlx::query_as::<_, WorkflowState>("SELECT * FROM workflow_states WHERE id = ?")
            .bind(&ticket.state_id)
            .fetch_one(&state.pool)
            .await
    {
        sync_ticket_slas(&state.pool, &ticket, &ws.category).await;
    }

    if ticket.assignee != old_assignee
        && let Some(ref new_a) = ticket.assignee
    {
        let _ = sqlx::query(
            "INSERT OR IGNORE INTO watchers (ticket_id, user_sub, created_at) VALUES (?, ?, ?)",
        )
        .bind(&ticket.id)
        .bind(new_a)
        .bind(now_iso())
        .execute(&state.pool)
        .await;
        state
            .notify(
                new_a,
                Some(&ticket.id),
                Some(&ticket.key_text),
                "assigned",
                &principal.sub,
                &format!("Assigned {}", ticket.key_text),
                &ticket.title,
            )
            .await;
    }

    notify_watchers(
        &state,
        &ticket,
        "updated",
        &principal.sub,
        &format!("Updated {}", ticket.key_text),
        &ticket.title,
    )
    .await;

    let _ = evaluate_rules(
        &state.pool,
        "ticket.updated",
        &ticket,
        &AutomationContext::default(),
        0,
    )
    .await;

    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "ticket.updated",
            Value::Object(changes),
        )
        .await;

    let refreshed = resolve_ticket(&state, &ticket.id).await?;
    let project_id = refreshed.project_id.clone();
    let project_key = refreshed.project_key.clone();
    let ticket_key = refreshed.key_text.clone();
    let summary = hydrate_summaries(&state, vec![refreshed])
        .await?
        .pop()
        .unwrap();
    state.emit_and_dispatch(
        "ticket.updated",
        Some(project_id),
        Some(project_key),
        Some(ticket_key),
        &principal.sub,
        json!({ "ticket": summary }),
    );
    Ok(Json(summary))
}

#[derive(Deserialize)]
pub struct MoveTicketBody {
    pub state: String,
    #[serde(default)]
    pub before_ticket: Option<String>,
    #[serde(default)]
    pub after_ticket: Option<String>,
    #[serde(default)]
    pub resolution: Option<String>,
}

pub async fn move_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<MoveTicketBody>,
) -> ApiResult<Json<TicketSummary>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let mut ticket = resolve_ticket(&state, &key).await?;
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
    require_bound_repo(&project)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let from_ws: WorkflowState = sqlx::query_as("SELECT * FROM workflow_states WHERE id = ?")
        .bind(&ticket.state_id)
        .fetch_one(&state.pool)
        .await?;
    let ws = resolve_state_for_project(&state, &ticket.project_id, Some(&body.state)).await?;
    let post = validate_transition(
        &state.pool,
        &project,
        &ticket,
        &from_ws,
        &ws,
        &principal,
        body.resolution.as_deref(),
    )
    .await?;
    if ws.category == "completed"
        && from_ws.category != "completed"
        && project.require_checks_on_close != 0
    {
        crate::server::checks::ensure_required_checks_passed(&state.pool, &ticket.id).await?;
    }

    if let Some(res) = body.resolution.filter(|s| !s.trim().is_empty()) {
        ticket.resolution = Some(res);
    }
    if let Some(res) = post.set_resolution {
        ticket.resolution = res;
    }
    if let Some(a) = post.set_assignee {
        ticket.assignee = a;
    }

    let after_rank = if let Some(ref a) = body.after_ticket {
        Some(resolve_ticket(&state, a).await?.board_rank)
    } else {
        None
    };
    let before_rank = if let Some(ref b) = body.before_ticket {
        Some(resolve_ticket(&state, b).await?.board_rank)
    } else {
        None
    };

    let new_rank = match (after_rank.as_deref(), before_rank.as_deref()) {
        (None, None) => {
            let tail: Option<String> = sqlx::query_scalar(
                "SELECT board_rank FROM tickets WHERE project_id = ? AND state_id = ? AND id != ? ORDER BY board_rank DESC LIMIT 1",
            )
            .bind(&ticket.project_id)
            .bind(&ws.id)
            .bind(&ticket.id)
            .fetch_optional(&state.pool)
            .await?;
            rank_between(tail.as_deref(), None)
        }
        (a, b) => rank_between(a, b),
    };

    let now = now_iso();
    ticket.state_id = ws.id.clone();
    ticket.board_rank = new_rank.clone();
    ticket.updated_at = now.clone();
    ticket.completed_at = if ws.category == "completed" {
        Some(now)
    } else {
        None
    };

    sqlx::query(
        "UPDATE tickets SET state_id = ?, board_rank = ?, resolution = ?, assignee = ?, updated_at = ?, completed_at = ? WHERE id = ?",
    )
    .bind(&ticket.state_id)
    .bind(&ticket.board_rank)
    .bind(&ticket.resolution)
    .bind(&ticket.assignee)
    .bind(&ticket.updated_at)
    .bind(&ticket.completed_at)
    .bind(&ticket.id)
    .execute(&state.pool)
    .await?;

    if needs_rebalance(&new_rank) {
        let col_ids: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM tickets WHERE project_id = ? AND state_id = ? ORDER BY board_rank ASC, number ASC",
        )
        .bind(&ticket.project_id)
        .bind(&ws.id)
        .fetch_all(&state.pool)
        .await?;
        let fresh = rebalance_ranks(col_ids.len());
        let mut tx = state.pool.begin().await?;
        for (tid, r) in col_ids.iter().zip(fresh.iter()) {
            sqlx::query("UPDATE tickets SET board_rank = ? WHERE id = ?")
                .bind(r)
                .bind(tid)
                .execute(&mut *tx)
                .await?;
            if tid == &ticket.id {
                ticket.board_rank = r.clone();
            }
        }
        tx.commit().await?;
    }

    if from_ws.id != ws.id {
        record_state_transition(
            &state.pool,
            &ticket.id,
            &ticket.project_id,
            Some(&from_ws),
            &ws,
            &principal.sub,
        )
        .await;
        sync_ticket_slas(&state.pool, &ticket, &ws.category).await;
        notify_watchers(
            &state,
            &ticket,
            "state_changed",
            &principal.sub,
            &format!("{} moved to {}", ticket.key_text, ws.name),
            &ticket.title,
        )
        .await;
    }

    let _ = evaluate_rules(
        &state.pool,
        "ticket.moved",
        &ticket,
        &AutomationContext::default(),
        0,
    )
    .await;

    state
        .metrics
        .tickets_moved_total
        .fetch_add(1, Ordering::Relaxed);
    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "ticket.moved",
            json!({ "from": from_ws.slug, "state": ws.slug, "board_rank": ticket.board_rank }),
        )
        .await;

    let refreshed = resolve_ticket(&state, &ticket.id).await?;
    let project_id = refreshed.project_id.clone();
    let project_key = refreshed.project_key.clone();
    let ticket_key = refreshed.key_text.clone();
    let summary = hydrate_summaries(&state, vec![refreshed])
        .await?
        .pop()
        .unwrap();
    state.emit_and_dispatch(
        "ticket.moved",
        Some(project_id),
        Some(project_key),
        Some(ticket_key),
        &principal.sub,
        json!({ "ticket": summary }),
    );
    Ok(Json(summary))
}

#[derive(Deserialize)]
pub struct BulkUpdateBody {
    pub tickets: Vec<String>,
    pub state: Option<String>,
    pub priority: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub assignee: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub cycle_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub milestone_id: Option<Option<String>>,
    #[serde(default)]
    pub add_labels: Vec<String>,
}

pub async fn bulk_update_tickets(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<BulkUpdateBody>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let mut updated = Vec::new();
    let now = now_iso();
    for key in &body.tickets {
        let ticket = resolve_ticket(&state, key).await?;
        principal.require_project_write(&ticket.project_key)?;
        if !principal.can_view_ticket(&state.pool, &ticket).await {
            return Err(ApiError::Forbidden("ticket is restricted".into()));
        }
        let project = resolve_project(&state, &ticket.project_id).await?;
        require_bound_repo(&project)?;
        if let Some(ref s) = body.state {
            let from_ws: WorkflowState =
                sqlx::query_as("SELECT * FROM workflow_states WHERE id = ?")
                    .bind(&ticket.state_id)
                    .fetch_one(&state.pool)
                    .await?;
            let ws = resolve_state_for_project(&state, &ticket.project_id, Some(s)).await?;
            if ws.category == "completed"
                && from_ws.category != "completed"
                && project.require_checks_on_close != 0
            {
                crate::server::checks::ensure_required_checks_passed(&state.pool, &ticket.id)
                    .await?;
            }
            let comp = if ws.category == "completed" {
                Some(now.clone())
            } else {
                None
            };
            sqlx::query(
                "UPDATE tickets SET state_id = ?, completed_at = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&ws.id)
            .bind(&comp)
            .bind(&now)
            .bind(&ticket.id)
            .execute(&state.pool)
            .await?;
            record_state_transition(
                &state.pool,
                &ticket.id,
                &ticket.project_id,
                Some(&from_ws),
                &ws,
                &principal.sub,
            )
            .await;
        }
        if let Some(ref p) = body.priority {
            let prio = validate_priority(p).map_err(|e| ApiError::BadRequest(e.to_string()))?;
            sqlx::query("UPDATE tickets SET priority = ?, updated_at = ? WHERE id = ?")
                .bind(&prio)
                .bind(&now)
                .bind(&ticket.id)
                .execute(&state.pool)
                .await?;
        }
        if let Some(ref a) = body.assignee {
            sqlx::query("UPDATE tickets SET assignee = ?, updated_at = ? WHERE id = ?")
                .bind(a.as_deref().filter(|s| !s.trim().is_empty()))
                .bind(&now)
                .bind(&ticket.id)
                .execute(&state.pool)
                .await?;
        }
        if let Some(ref c) = body.cycle_id {
            sqlx::query("UPDATE tickets SET cycle_id = ?, updated_at = ? WHERE id = ?")
                .bind(c.as_deref().filter(|s| !s.trim().is_empty()))
                .bind(&now)
                .bind(&ticket.id)
                .execute(&state.pool)
                .await?;
        }
        if let Some(ref m) = body.milestone_id {
            sqlx::query("UPDATE tickets SET milestone_id = ?, updated_at = ? WHERE id = ?")
                .bind(m.as_deref().filter(|s| !s.trim().is_empty()))
                .bind(&now)
                .bind(&ticket.id)
                .execute(&state.pool)
                .await?;
        }
        for lbl_ref in &body.add_labels {
            if let Some(lid) = sqlx::query_scalar::<_, String>(
                "SELECT id FROM labels WHERE (project_id = ? OR project_id IS NULL) AND (id = ? OR lower(name) = ?)",
            )
            .bind(&ticket.project_id)
            .bind(lbl_ref)
            .bind(lbl_ref.to_ascii_lowercase())
            .fetch_optional(&state.pool)
            .await?
            {
                let _ = sqlx::query(
                    "INSERT OR IGNORE INTO ticket_labels (ticket_id, label_id) VALUES (?, ?)",
                )
                .bind(&ticket.id)
                .bind(&lid)
                .execute(&state.pool)
                .await;
            }
        }
        updated.push(ticket.key_text);
    }
    Ok(Json(json!({ "updated": updated })))
}

pub async fn delete_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    sqlx::query("DELETE FROM tickets WHERE id = ?")
        .bind(&ticket.id)
        .execute(&state.pool)
        .await?;
    state.emit_and_dispatch(
        "ticket.deleted",
        Some(ticket.project_id),
        Some(ticket.project_key),
        Some(ticket.key_text.clone()),
        &principal.sub,
        json!({ "key": ticket.key_text }),
    );
    Ok(Json(json!({ "deleted": ticket.key_text })))
}

// --- Clone & Cross-Project Move ---

#[derive(Deserialize, Default)]
pub struct CloneTicketBody {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default = "default_true_val")]
    pub include_checklist: bool,
    #[serde(default = "default_true_val")]
    pub include_labels: bool,
    #[serde(default)]
    pub include_subtasks: bool,
}

fn default_true_val() -> bool {
    true
}

pub async fn clone_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CloneTicketBody>,
) -> ApiResult<(StatusCode, Json<TicketSummary>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let orig = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&orig.project_key)?;
    let project = resolve_project(&state, &orig.project_id).await?;
    require_bound_repo(&project)?;
    let ws = resolve_state_for_project(&state, &orig.project_id, None).await?;
    let now = now_iso();

    let mut tx = state.pool.begin().await?;
    let next_num: i64 = sqlx::query_scalar(
        "UPDATE projects SET next_issue_number = next_issue_number + 1, updated_at = ? WHERE id = ? RETURNING next_issue_number - 1",
    )
    .bind(&now)
    .bind(&orig.project_id)
    .fetch_one(&mut *tx)
    .await?;

    let new_key = format!("{}-{next_num}", orig.project_key);
    let new_id = Uuid::now_v7().to_string();
    let new_title = body
        .title
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Clone of {}", orig.title));

    sqlx::query(concat!(
        "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, description_md, ",
        "state_id, priority, assignee, reporter, parent_id, cycle_id, milestone_id, estimate_points, ",
        "start_date, due_at, original_estimate_minutes, remaining_estimate_minutes, security_level, board_rank, created_at, updated_at) ",
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ))
    .bind(&new_id)
    .bind(&orig.project_id)
    .bind(&orig.project_key)
    .bind(next_num)
    .bind(&new_key)
    .bind(&orig.kind)
    .bind(&new_title)
    .bind(&orig.description_md)
    .bind(&ws.id)
    .bind(&orig.priority)
    .bind(&orig.assignee)
    .bind(&principal.sub)
    .bind(&orig.parent_id)
    .bind(&orig.cycle_id)
    .bind(&orig.milestone_id)
    .bind(orig.estimate_points)
    .bind(&orig.start_date)
    .bind(&orig.due_at)
    .bind(orig.original_estimate_minutes)
    .bind(orig.original_estimate_minutes)
    .bind(&orig.security_level)
    .bind(rank_between(Some(&orig.board_rank), None))
    .bind(&now)
    .bind(&now)
    .execute(&mut *tx)
    .await?;

    if body.include_labels {
        sqlx::query("INSERT OR IGNORE INTO ticket_labels (ticket_id, label_id) SELECT ?, label_id FROM ticket_labels WHERE ticket_id = ?")
            .bind(&new_id)
            .bind(&orig.id)
            .execute(&mut *tx)
            .await?;
    }
    if body.include_checklist {
        let items: Vec<(String, i64)> = sqlx::query_as(
            "SELECT text, position FROM ticket_checklists WHERE ticket_id = ? ORDER BY position ASC",
        )
        .bind(&orig.id)
        .fetch_all(&mut *tx)
        .await?;
        for (txt, pos) in items {
            sqlx::query("INSERT INTO ticket_checklists (id, ticket_id, text, done, position, created_at) VALUES (?, ?, ?, 0, ?, ?)")
                .bind(Uuid::now_v7().to_string())
                .bind(&new_id)
                .bind(txt)
                .bind(pos)
                .bind(&now)
                .execute(&mut *tx)
                .await?;
        }
    }
    sqlx::query("INSERT OR IGNORE INTO ticket_links (id, source_ticket_id, target_ticket_id, kind, created_by, created_at) VALUES (?, ?, ?, 'relates_to', ?, ?)")
        .bind(Uuid::now_v7().to_string())
        .bind(&new_id)
        .bind(&orig.id)
        .bind(&principal.sub)
        .bind(&now)
        .execute(&mut *tx)
        .await?;

    if body.include_subtasks {
        let subs: Vec<TicketRow> =
            sqlx::query_as("SELECT * FROM tickets WHERE parent_id = ? AND archived_at IS NULL")
                .bind(&orig.id)
                .fetch_all(&mut *tx)
                .await?;
        for sub in subs {
            let snum: i64 = sqlx::query_scalar(
                "UPDATE projects SET next_issue_number = next_issue_number + 1, updated_at = ? WHERE id = ? RETURNING next_issue_number - 1",
            )
            .bind(&now)
            .bind(&orig.project_id)
            .fetch_one(&mut *tx)
            .await?;
            let skey = format!("{}-{snum}", orig.project_key);
            sqlx::query(concat!(
                "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, description_md, ",
                "state_id, priority, reporter, parent_id, board_rank, created_at, updated_at) ",
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'n', ?, ?)"
            ))
            .bind(Uuid::now_v7().to_string())
            .bind(&orig.project_id)
            .bind(&orig.project_key)
            .bind(snum)
            .bind(&skey)
            .bind(&sub.kind)
            .bind(&sub.title)
            .bind(&sub.description_md)
            .bind(&ws.id)
            .bind(&sub.priority)
            .bind(&principal.sub)
            .bind(&new_id)
            .bind(&now)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }
    }

    tx.commit().await?;
    let cloned = resolve_ticket(&state, &new_id).await?;
    let summary = hydrate_summaries(&state, vec![cloned])
        .await?
        .pop()
        .unwrap();
    Ok((StatusCode::CREATED, Json(summary)))
}

#[derive(Deserialize)]
pub struct MoveProjectBody {
    pub target_project: String,
    #[serde(default)]
    pub target_state: Option<String>,
}

pub async fn move_ticket_project(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<MoveProjectBody>,
) -> ApiResult<Json<TicketSummary>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let orig = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&orig.project_key)?;
    let target = resolve_project(&state, &body.target_project).await?;
    principal.require_project_write(&target.key)?;
    require_bound_repo(&target)?;
    if target.id == orig.project_id {
        return Err(ApiError::BadRequest(
            "ticket is already in target project".into(),
        ));
    }
    let target_ws =
        resolve_state_for_project(&state, &target.id, body.target_state.as_deref()).await?;
    let now = now_iso();

    let mut tx = state.pool.begin().await?;
    let next_num: i64 = sqlx::query_scalar(
        "UPDATE projects SET next_issue_number = next_issue_number + 1, updated_at = ? WHERE id = ? RETURNING next_issue_number - 1",
    )
    .bind(&now)
    .bind(&target.id)
    .fetch_one(&mut *tx)
    .await?;
    let new_key = format!("{}-{next_num}", target.key);

    sqlx::query(
        "INSERT OR REPLACE INTO ticket_key_aliases (old_key, ticket_id, moved_at) VALUES (?, ?, ?)",
    )
    .bind(&orig.key_text)
    .bind(&orig.id)
    .bind(&now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE tickets SET project_id = ?, project_key = ?, number = ?, key_text = ?, state_id = ?, cycle_id = NULL, milestone_id = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(&target.id)
    .bind(&target.key)
    .bind(next_num)
    .bind(&new_key)
    .bind(&target_ws.id)
    .bind(&now)
    .bind(&orig.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    state
        .record_activity(
            &target.id,
            Some(&orig.id),
            &principal.sub,
            "ticket.moved_project",
            json!({ "old_key": orig.key_text, "new_key": new_key }),
        )
        .await;

    let moved = resolve_ticket(&state, &orig.id).await?;
    let summary = hydrate_summaries(&state, vec![moved]).await?.pop().unwrap();
    Ok(Json(summary))
}

// --- Watchers ---

pub async fn list_watchers(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<String>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT user_sub FROM watchers WHERE ticket_id = ? ORDER BY created_at ASC",
    )
    .bind(&ticket.id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize, Default)]
pub struct AddWatcherBody {
    #[serde(default)]
    pub user: Option<String>,
}

pub async fn add_watcher(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    body: Option<Json<AddWatcherBody>>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    let target = body
        .and_then(|b| b.0.user)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(principal.sub);
    sqlx::query(
        "INSERT OR IGNORE INTO watchers (ticket_id, user_sub, created_at) VALUES (?, ?, ?)",
    )
    .bind(&ticket.id)
    .bind(&target)
    .bind(now_iso())
    .execute(&state.pool)
    .await?;
    Ok(Json(
        json!({ "watching": target, "ticket": ticket.key_text }),
    ))
}

pub async fn remove_watcher(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, sub)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    let target = if sub == "@me" {
        principal.sub.as_str()
    } else {
        sub.as_str()
    };
    sqlx::query("DELETE FROM watchers WHERE ticket_id = ? AND user_sub = ?")
        .bind(&ticket.id)
        .bind(target)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "unwatched": target })))
}

// --- Comments & reactions ---

pub async fn list_comments(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<CommentView>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    Ok(Json(load_comments(&state, &ticket.id).await?))
}

#[derive(Deserialize)]
pub struct CreateCommentBody {
    pub body_md: String,
}

pub async fn create_comment(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateCommentBody>,
) -> ApiResult<(StatusCode, Json<CommentView>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let project = resolve_project(&state, &ticket.project_id).await?;
    require_bound_repo(&project)?;
    if body.body_md.trim().is_empty() {
        return Err(ApiError::BadRequest("comment body cannot be empty".into()));
    }
    let now = now_iso();
    let row = CommentRow {
        id: Uuid::now_v7().to_string(),
        ticket_id: ticket.id.clone(),
        author: principal.sub.clone(),
        body_md: body.body_md,
        edited: 0,
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    sqlx::query(
        "INSERT INTO comments (id, ticket_id, author, body_md, edited, created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?)",
    )
    .bind(&row.id)
    .bind(&row.ticket_id)
    .bind(&row.author)
    .bind(&row.body_md)
    .bind(&row.created_at)
    .bind(&row.updated_at)
    .execute(&state.pool)
    .await?;

    sqlx::query("UPDATE tickets SET updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&ticket.id)
        .execute(&state.pool)
        .await?;
    sqlx::query(
        "INSERT OR IGNORE INTO watchers (ticket_id, user_sub, created_at) VALUES (?, ?, ?)",
    )
    .bind(&ticket.id)
    .bind(&principal.sub)
    .bind(&now)
    .execute(&state.pool)
    .await?;

    if principal.sub != ticket.reporter {
        mark_first_response(&state.pool, &ticket.id).await;
    }

    for mentioned in extract_user_mentions(&row.body_md) {
        state
            .notify(
                &mentioned,
                Some(&ticket.id),
                Some(&ticket.key_text),
                "mention",
                &principal.sub,
                &format!("Mentioned in {}", ticket.key_text),
                &row.body_md,
            )
            .await;
    }
    notify_watchers(
        &state,
        &ticket,
        "comment",
        &principal.sub,
        &format!("New comment on {}", ticket.key_text),
        &row.body_md,
    )
    .await;

    let _ = evaluate_rules(
        &state.pool,
        "comment.created",
        &ticket,
        &AutomationContext::default(),
        0,
    )
    .await;

    let view = CommentView {
        comment: row,
        reactions: Vec::new(),
    };
    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "comment.created",
            json!({ "comment_id": view.comment.id }),
        )
        .await;
    state.emit_and_dispatch(
        "comment.created",
        Some(ticket.project_id),
        Some(ticket.project_key),
        Some(ticket.key_text),
        &principal.sub,
        json!({ "comment": view }),
    );
    Ok((StatusCode::CREATED, Json(view)))
}

pub async fn update_comment(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, comment_id)): Path<(String, String)>,
    Json(body): Json<CreateCommentBody>,
) -> ApiResult<Json<CommentRow>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let project = resolve_project(&state, &ticket.project_id).await?;
    require_bound_repo(&project)?;
    if body.body_md.trim().is_empty() {
        return Err(ApiError::BadRequest("comment body cannot be empty".into()));
    }
    let mut row: CommentRow =
        sqlx::query_as("SELECT * FROM comments WHERE id = ? AND ticket_id = ?")
            .bind(&comment_id)
            .bind(&ticket.id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("comment not found".into()))?;
    if row.author != principal.sub && !principal.admin {
        return Err(ApiError::Forbidden(
            "only the comment author or admin can edit".into(),
        ));
    }
    row.body_md = body.body_md;
    row.edited = 1;
    row.updated_at = now_iso();
    sqlx::query("UPDATE comments SET body_md = ?, edited = 1, updated_at = ? WHERE id = ?")
        .bind(&row.body_md)
        .bind(&row.updated_at)
        .bind(&row.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(row))
}

#[derive(Deserialize)]
pub struct ToggleReactionBody {
    pub emoji: String,
}

pub async fn toggle_reaction(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, comment_id)): Path<(String, String)>,
    Json(body): Json<ToggleReactionBody>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let emoji = body.emoji.trim();
    if emoji.is_empty() || emoji.len() > 16 {
        return Err(ApiError::BadRequest("invalid emoji".into()));
    }
    let removed = sqlx::query(
        "DELETE FROM comment_reactions WHERE comment_id = ? AND user_sub = ? AND emoji = ?",
    )
    .bind(&comment_id)
    .bind(&principal.sub)
    .bind(emoji)
    .execute(&state.pool)
    .await?
    .rows_affected();
    let active = if removed == 0 {
        sqlx::query(
            "INSERT INTO comment_reactions (comment_id, user_sub, emoji, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(&comment_id)
        .bind(&principal.sub)
        .bind(emoji)
        .bind(now_iso())
        .execute(&state.pool)
        .await?;
        true
    } else {
        false
    };
    Ok(Json(
        json!({ "comment_id": comment_id, "emoji": emoji, "active": active }),
    ))
}

pub async fn delete_comment(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, comment_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let affected = if principal.admin || principal.perm_for_project(&ticket.project_key).admin {
        sqlx::query("DELETE FROM comments WHERE id = ? AND ticket_id = ?")
            .bind(&comment_id)
            .bind(&ticket.id)
            .execute(&state.pool)
            .await?
            .rows_affected()
    } else {
        sqlx::query("DELETE FROM comments WHERE id = ? AND ticket_id = ? AND author = ?")
            .bind(&comment_id)
            .bind(&ticket.id)
            .bind(&principal.sub)
            .execute(&state.pool)
            .await?
            .rows_affected()
    };
    if affected == 0 {
        return Err(ApiError::NotFound("comment not found".into()));
    }
    Ok(Json(json!({ "deleted": comment_id })))
}

// --- Checklist ---

pub async fn list_checklist(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<ChecklistItem>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    let rows =
        sqlx::query_as("SELECT * FROM ticket_checklists WHERE ticket_id = ? ORDER BY position ASC")
            .bind(&ticket.id)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateChecklistBody {
    pub text: String,
}

pub async fn create_checklist_item(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateChecklistBody>,
) -> ApiResult<(StatusCode, Json<ChecklistItem>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let project = resolve_project(&state, &ticket.project_id).await?;
    require_bound_repo(&project)?;
    let pos: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(position), -1) + 1 FROM ticket_checklists WHERE ticket_id = ?",
    )
    .bind(&ticket.id)
    .fetch_one(&state.pool)
    .await?;
    let item = ChecklistItem {
        id: Uuid::now_v7().to_string(),
        ticket_id: ticket.id,
        text: body.text.trim().to_owned(),
        done: 0,
        position: pos,
        created_at: now_iso(),
    };
    sqlx::query(
        "INSERT INTO ticket_checklists (id, ticket_id, text, done, position, created_at) VALUES (?, ?, ?, 0, ?, ?)",
    )
    .bind(&item.id)
    .bind(&item.ticket_id)
    .bind(&item.text)
    .bind(item.position)
    .bind(&item.created_at)
    .execute(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(item)))
}

#[derive(Deserialize)]
pub struct UpdateChecklistBody {
    pub text: Option<String>,
    pub done: Option<bool>,
}

pub async fn update_checklist_item(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, item_id)): Path<(String, String)>,
    Json(body): Json<UpdateChecklistBody>,
) -> ApiResult<Json<ChecklistItem>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let project = resolve_project(&state, &ticket.project_id).await?;
    require_bound_repo(&project)?;
    let mut item: ChecklistItem =
        sqlx::query_as("SELECT * FROM ticket_checklists WHERE id = ? AND ticket_id = ?")
            .bind(&item_id)
            .bind(&ticket.id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("checklist item not found".into()))?;
    if let Some(t) = body.text {
        item.text = t.trim().to_owned();
    }
    if let Some(d) = body.done {
        item.done = if d { 1 } else { 0 };
    }
    sqlx::query("UPDATE ticket_checklists SET text = ?, done = ? WHERE id = ?")
        .bind(&item.text)
        .bind(item.done)
        .bind(&item.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(item))
}

pub async fn delete_checklist_item(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, item_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    sqlx::query("DELETE FROM ticket_checklists WHERE id = ? AND ticket_id = ?")
        .bind(&item_id)
        .bind(&ticket.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": item_id })))
}

// --- Typed issue links ---

pub async fn list_links(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<TicketLinkView>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    Ok(Json(load_ticket_links(&state, &ticket.id).await?))
}

#[derive(Deserialize)]
pub struct CreateLinkBody {
    pub target: String,
    pub kind: String,
}

pub async fn create_link(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateLinkBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let source = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&source.project_key)?;
    let target = resolve_ticket(&state, &body.target).await?;
    principal.require_project_read(&target.project_key)?;

    let kind = validate_link_kind(&body.kind).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if kind == "blocks" {
        check_no_blocks_cycle(&state.pool, &source.id, &target.id)
            .await
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    let id = Uuid::now_v7().to_string();
    let now = now_iso();
    sqlx::query(
        "INSERT INTO ticket_links (id, source_ticket_id, target_ticket_id, kind, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&source.id)
    .bind(&target.id)
    .bind(&kind)
    .bind(&principal.sub)
    .bind(&now)
    .execute(&state.pool)
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({ "id": id, "source": source.key_text, "target": target.key_text, "kind": kind }),
        ),
    ))
}

pub async fn delete_link(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, link_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    sqlx::query(
        "DELETE FROM ticket_links WHERE id = ? AND (source_ticket_id = ? OR target_ticket_id = ?)",
    )
    .bind(&link_id)
    .bind(&ticket.id)
    .bind(&ticket.id)
    .execute(&state.pool)
    .await?;
    Ok(Json(json!({ "deleted": link_id })))
}

// --- Dev links (veco / cast / bank / git) ---

pub async fn list_dev_links(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<DevLink>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    let rows =
        sqlx::query_as("SELECT * FROM dev_links WHERE ticket_id = ? ORDER BY updated_at DESC")
            .bind(&ticket.id)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateDevLinkBody {
    pub provider: String,
    pub kind: String,
    pub external_id: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_open")]
    pub status: String,
    #[serde(default)]
    pub metadata: Value,
}

fn default_open() -> String {
    "open".into()
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert_dev_link(
    state: &AppState,
    ticket: &TicketRow,
    provider: &str,
    kind: &str,
    external_id: &str,
    repo: &str,
    title: &str,
    url: &str,
    status: &str,
    metadata: &Value,
) -> ApiResult<DevLink> {
    let id = Uuid::now_v7().to_string();
    let now = now_iso();
    let meta = if metadata.is_null() {
        "{}".to_owned()
    } else {
        metadata.to_string()
    };
    sqlx::query(concat!(
        "INSERT INTO dev_links (id, ticket_id, provider, kind, external_id, repo, title, url, status, metadata_json, created_at, updated_at) ",
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ",
        "ON CONFLICT(ticket_id, provider, kind, external_id) DO UPDATE SET ",
        "repo = excluded.repo, title = excluded.title, url = excluded.url, status = excluded.status, ",
        "metadata_json = excluded.metadata_json, updated_at = excluded.updated_at"
    ))
    .bind(&id)
    .bind(&ticket.id)
    .bind(provider)
    .bind(kind)
    .bind(external_id)
    .bind(repo)
    .bind(title)
    .bind(url)
    .bind(status)
    .bind(&meta)
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await?;
    let row: DevLink = sqlx::query_as(
        "SELECT * FROM dev_links WHERE ticket_id = ? AND provider = ? AND kind = ? AND external_id = ?",
    )
    .bind(&ticket.id)
    .bind(provider)
    .bind(kind)
    .bind(external_id)
    .fetch_one(&state.pool)
    .await?;
    Ok(row)
}

pub async fn create_dev_link(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateDevLinkBody>,
) -> ApiResult<(StatusCode, Json<DevLink>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let link = upsert_dev_link(
        &state,
        &ticket,
        body.provider.trim(),
        body.kind.trim(),
        body.external_id.trim(),
        body.repo.trim(),
        body.title.trim(),
        body.url.trim(),
        body.status.trim(),
        &body.metadata,
    )
    .await?;
    state.emit_and_dispatch(
        "dev_link.updated",
        Some(ticket.project_id),
        Some(ticket.project_key),
        Some(ticket.key_text),
        &principal.sub,
        json!({ "dev_link": link }),
    );
    Ok((StatusCode::CREATED, Json(link)))
}

pub async fn delete_dev_link(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, link_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    sqlx::query("DELETE FROM dev_links WHERE id = ? AND ticket_id = ?")
        .bind(&link_id)
        .bind(&ticket.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "deleted": link_id })))
}

// --- Worklogs & activity ---

pub async fn list_worklogs(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<Worklog>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    let rows = sqlx::query_as("SELECT * FROM worklogs WHERE ticket_id = ? ORDER BY logged_at DESC")
        .bind(&ticket.id)
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateWorklogBody {
    pub minutes: i64,
    #[serde(default)]
    pub note: String,
}

pub async fn create_worklog(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CreateWorklogBody>,
) -> ApiResult<(StatusCode, Json<Worklog>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let project = resolve_project(&state, &ticket.project_id).await?;
    require_bound_repo(&project)?;
    if body.minutes <= 0 {
        return Err(ApiError::BadRequest("minutes must be positive".into()));
    }
    let wl = Worklog {
        id: Uuid::now_v7().to_string(),
        ticket_id: ticket.id.clone(),
        author: principal.sub,
        minutes: body.minutes,
        note: body.note,
        logged_at: now_iso(),
    };
    sqlx::query(
        "INSERT INTO worklogs (id, ticket_id, author, minutes, note, logged_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&wl.id)
    .bind(&wl.ticket_id)
    .bind(&wl.author)
    .bind(wl.minutes)
    .bind(&wl.note)
    .bind(&wl.logged_at)
    .execute(&state.pool)
    .await?;

    if let Some(rem) = ticket.remaining_estimate_minutes {
        let next_rem = (rem - body.minutes).max(0);
        sqlx::query(
            "UPDATE tickets SET remaining_estimate_minutes = ?, updated_at = ? WHERE id = ?",
        )
        .bind(next_rem)
        .bind(now_iso())
        .bind(&ticket.id)
        .execute(&state.pool)
        .await?;
    }
    Ok((StatusCode::CREATED, Json(wl)))
}

#[derive(Deserialize)]
pub struct UpdateWorklogBody {
    pub minutes: Option<i64>,
    pub note: Option<String>,
}

pub async fn update_worklog(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, wl_id)): Path<(String, String)>,
    Json(body): Json<UpdateWorklogBody>,
) -> ApiResult<Json<Worklog>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let project = resolve_project(&state, &ticket.project_id).await?;
    require_bound_repo(&project)?;
    let mut wl: Worklog = sqlx::query_as("SELECT * FROM worklogs WHERE id = ? AND ticket_id = ?")
        .bind(&wl_id)
        .bind(&ticket.id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("worklog not found".into()))?;
    if wl.author != principal.sub && !principal.admin {
        return Err(ApiError::Forbidden(
            "cannot edit another user's worklog".into(),
        ));
    }
    if let Some(m) = body.minutes {
        if m <= 0 {
            return Err(ApiError::BadRequest("minutes must be positive".into()));
        }
        wl.minutes = m;
    }
    if let Some(n) = body.note {
        wl.note = n;
    }
    sqlx::query("UPDATE worklogs SET minutes = ?, note = ? WHERE id = ?")
        .bind(wl.minutes)
        .bind(&wl.note)
        .bind(&wl.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(wl))
}

pub async fn delete_worklog(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, wl_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let affected = if principal.admin {
        sqlx::query("DELETE FROM worklogs WHERE id = ? AND ticket_id = ?")
            .bind(&wl_id)
            .bind(&ticket.id)
            .execute(&state.pool)
            .await?
            .rows_affected()
    } else {
        sqlx::query("DELETE FROM worklogs WHERE id = ? AND ticket_id = ? AND author = ?")
            .bind(&wl_id)
            .bind(&ticket.id)
            .bind(&principal.sub)
            .execute(&state.pool)
            .await?
            .rows_affected()
    };
    if affected == 0 {
        return Err(ApiError::NotFound("worklog not found".into()));
    }
    Ok(Json(json!({ "deleted": wl_id })))
}

pub async fn list_activity(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<ActivityEntry>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    let rows = sqlx::query_as(
        "SELECT * FROM activity_log WHERE ticket_id = ? ORDER BY created_at DESC LIMIT 100",
    )
    .bind(&ticket.id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct FrontierQuery {
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub wave: Option<i64>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default = "default_frontier_limit")]
    pub limit: i64,
}

fn default_frontier_limit() -> i64 {
    100
}

pub async fn ready_tickets(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<FrontierQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;

    let now = now_iso();
    let plan_filter_id = if let Some(ref p) = q.plan
        && !p.trim().is_empty()
    {
        let plan_ticket = crate::server::plans::resolve_plan_ticket(&state, p).await?;
        if !principal.can_view_ticket(&state.pool, &plan_ticket).await {
            return Err(ApiError::Forbidden("ticket is restricted".into()));
        }
        Some(plan_ticket.id)
    } else {
        None
    };

    let mut qb: QueryBuilder<'_, sqlx::Sqlite> = QueryBuilder::new(concat!(
        "SELECT t.* FROM tickets t ",
        "JOIN workflow_states ws ON ws.id = t.state_id ",
        "WHERE t.project_id = "
    ));
    qb.push_bind(project.id.clone());
    qb.push(" AND t.archived_at IS NULL AND t.kind NOT IN ('plan', 'epic') ");
    qb.push("AND ws.category IN ('backlog', 'unstarted') ");
    qb.push("AND (t.claim_expires_at IS NULL OR t.claim_expires_at <= ");
    qb.push_bind(now);
    qb.push(") ");
    qb.push(concat!(
        "AND NOT EXISTS (",
        "SELECT 1 FROM ticket_links tl ",
        "JOIN tickets bt ON bt.id = tl.source_ticket_id ",
        "JOIN workflow_states bws ON bws.id = bt.state_id ",
        "WHERE tl.target_ticket_id = t.id AND tl.kind = 'blocks' ",
        "AND bt.archived_at IS NULL AND bws.category NOT IN ('completed', 'canceled')",
        ") "
    ));
    if let Some(pid) = plan_filter_id {
        qb.push("AND t.plan_id = ");
        qb.push_bind(pid);
        qb.push(" ");
    }
    if let Some(w) = q.wave {
        qb.push("AND t.wave_index = ");
        qb.push_bind(w);
        qb.push(" ");
    }
    if let Some(ref k) = q.kind
        && !k.trim().is_empty()
    {
        qb.push("AND lower(t.kind) = ");
        qb.push_bind(k.trim().to_ascii_lowercase());
        qb.push(" ");
    }
    if let Some(ref lbl) = q.label
        && !lbl.trim().is_empty()
    {
        qb.push("AND EXISTS (SELECT 1 FROM ticket_labels tl JOIN labels l ON l.id = tl.label_id WHERE tl.ticket_id = t.id AND lower(l.name) = ");
        qb.push_bind(lbl.trim().to_ascii_lowercase());
        qb.push(") ");
    }
    qb.push(concat!(
        "ORDER BY COALESCE(t.wave_index, 999999) ASC, ",
        "CASE t.priority WHEN 'urgent' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, ",
        "(SELECT COUNT(*) FROM ticket_links dl WHERE dl.source_ticket_id = t.id AND dl.kind = 'blocks') DESC, ",
        "t.number ASC LIMIT "
    ));
    qb.push_bind(q.limit.clamp(1, 500));

    let rows: Vec<TicketRow> = qb.build_query_as().fetch_all(&state.pool).await?;
    let mut visible = Vec::with_capacity(rows.len());
    for r in rows {
        if principal.can_view_ticket(&state.pool, &r).await {
            visible.push(r);
        }
    }
    let summaries = hydrate_summaries(&state, visible).await?;
    let mut out = Vec::with_capacity(summaries.len());
    for s in summaries {
        let unblock_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ticket_links tl JOIN tickets tt ON tt.id = tl.target_ticket_id JOIN workflow_states tws ON tws.id = tt.state_id WHERE tl.source_ticket_id = ? AND tl.kind = 'blocks' AND tt.archived_at IS NULL AND tws.category NOT IN ('completed', 'canceled')",
        )
        .bind(&s.ticket.id)
        .fetch_one(&state.pool)
        .await?;
        out.push(json!({
            "ticket": s,
            "unblocks_count": unblock_count,
        }));
    }
    Ok(Json(out))
}

#[derive(sqlx::FromRow)]
struct BlockerRow {
    #[sqlx(flatten)]
    ticket: TicketRow,
    state_category: String,
}

pub async fn blocked_tickets(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<FrontierQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;

    let plan_filter_id = if let Some(ref p) = q.plan
        && !p.trim().is_empty()
    {
        let plan_ticket = crate::server::plans::resolve_plan_ticket(&state, p).await?;
        if !principal.can_view_ticket(&state.pool, &plan_ticket).await {
            return Err(ApiError::Forbidden("ticket is restricted".into()));
        }
        Some(plan_ticket.id)
    } else {
        None
    };

    let mut qb: QueryBuilder<'_, sqlx::Sqlite> = QueryBuilder::new(concat!(
        "SELECT t.* FROM tickets t ",
        "JOIN workflow_states ws ON ws.id = t.state_id ",
        "WHERE t.project_id = "
    ));
    qb.push_bind(project.id.clone());
    qb.push(" AND t.archived_at IS NULL AND ws.category NOT IN ('completed', 'canceled') ");
    qb.push(concat!(
        "AND EXISTS (",
        "SELECT 1 FROM ticket_links tl ",
        "JOIN tickets bt ON bt.id = tl.source_ticket_id ",
        "JOIN workflow_states bws ON bws.id = bt.state_id ",
        "WHERE tl.target_ticket_id = t.id AND tl.kind = 'blocks' ",
        "AND bt.archived_at IS NULL AND bws.category NOT IN ('completed', 'canceled')",
        ") "
    ));
    if let Some(pid) = plan_filter_id {
        qb.push("AND t.plan_id = ");
        qb.push_bind(pid);
        qb.push(" ");
    }
    qb.push("ORDER BY COALESCE(t.wave_index, 999999) ASC, t.number ASC LIMIT ");
    qb.push_bind(q.limit.clamp(1, 500));

    let rows: Vec<TicketRow> = qb.build_query_as().fetch_all(&state.pool).await?;
    let mut visible = Vec::with_capacity(rows.len());
    for r in rows {
        if principal.can_view_ticket(&state.pool, &r).await {
            visible.push(r);
        }
    }
    let summaries = hydrate_summaries(&state, visible).await?;
    let mut out = Vec::with_capacity(summaries.len());
    for s in summaries {
        let blockers: Vec<BlockerRow> = sqlx::query_as(concat!(
            "SELECT bt.*, bws.category AS state_category ",
            "FROM ticket_links tl ",
            "JOIN tickets bt ON bt.id = tl.source_ticket_id ",
            "JOIN workflow_states bws ON bws.id = bt.state_id ",
            "WHERE tl.target_ticket_id = ? AND tl.kind = 'blocks' ",
            "AND bt.archived_at IS NULL AND bws.category NOT IN ('completed', 'canceled') ",
            "ORDER BY bt.number ASC"
        ))
        .bind(&s.ticket.id)
        .fetch_all(&state.pool)
        .await?;
        let mut blocker_views: Vec<Value> = Vec::with_capacity(blockers.len());
        for b in blockers {
            if principal.perm_for_project(&b.ticket.project_key).read
                && principal.can_view_ticket(&state.pool, &b.ticket).await
            {
                blocker_views.push(json!({
                    "key": b.ticket.key_text,
                    "title": b.ticket.title,
                    "state_category": b.state_category,
                }));
            }
        }
        out.push(json!({
            "ticket": s,
            "blockers": blocker_views,
        }));
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct ClaimTicketBody {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default = "default_claim_ttl")]
    pub ttl_seconds: i64,
}

fn default_claim_ttl() -> i64 {
    1800
}

pub async fn claim_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<ClaimTicketBody>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }
    let project = resolve_project(&state, &ticket.project_id).await?;
    require_bound_repo(&project)?;

    if ticket.archived_at.is_some() {
        return Err(ApiError::Conflict(format!(
            "cannot claim archived ticket {}",
            ticket.key_text
        )));
    }
    let current_ws: Option<WorkflowState> =
        sqlx::query_as("SELECT * FROM workflow_states WHERE id = ?")
            .bind(&ticket.state_id)
            .fetch_optional(&state.pool)
            .await?;
    if let Some(ref ws) = current_ws
        && matches!(ws.category.as_str(), "completed" | "canceled")
    {
        return Err(ApiError::Conflict(format!(
            "cannot claim {} ticket {}",
            ws.category, ticket.key_text
        )));
    }

    let ttl = body.ttl_seconds.clamp(60, 86_400);
    let now_dt = chrono::Utc::now();
    let now = now_dt.to_rfc3339();
    let expires = (now_dt + chrono::Duration::seconds(ttl)).to_rfc3339();
    let agent_id = body
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let branch = body
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let updated = sqlx::query(concat!(
        "UPDATE tickets SET claimed_by = ?, claim_agent_id = ?, ",
        "claim_branch = CASE WHEN claim_expires_at IS NOT NULL AND claim_expires_at > ? THEN COALESCE(?, claim_branch) ELSE ? END, ",
        "claimed_at = ?, claim_expires_at = ?, assignee = COALESCE(assignee, ?), updated_at = ? ",
        "WHERE id = ? AND (claim_expires_at IS NULL OR claim_expires_at <= ? ",
        "OR (claimed_by = ? AND COALESCE(claim_agent_id, '') = COALESCE(?, '')))"
    ))
    .bind(&principal.sub)
    .bind(&agent_id)
    .bind(&now)
    .bind(&branch)
    .bind(&branch)
    .bind(&now)
    .bind(&expires)
    .bind(&principal.sub)
    .bind(&now)
    .bind(&ticket.id)
    .bind(&now)
    .bind(&principal.sub)
    .bind(&agent_id)
    .execute(&state.pool)
    .await?
    .rows_affected();

    if updated == 0 {
        let current = resolve_ticket(&state, &ticket.id).await?;
        return Err(ApiError::Conflict(format!(
            "ticket {} is already claimed by {}{} until {}",
            current.key_text,
            current.claimed_by.as_deref().unwrap_or("unknown"),
            current
                .claim_agent_id
                .as_deref()
                .map(|a| format!(" ({a})"))
                .unwrap_or_default(),
            current.claim_expires_at.as_deref().unwrap_or("unknown"),
        )));
    }

    // Move unstarted/backlog ticket to first started state.
    if current_ws
        .as_ref()
        .is_some_and(|ws| matches!(ws.category.as_str(), "triage" | "backlog" | "unstarted"))
        && let Some(started_ws) = sqlx::query_as::<_, WorkflowState>(
            "SELECT * FROM workflow_states WHERE project_id = ? AND category = 'started' ORDER BY position ASC LIMIT 1",
        )
        .bind(&ticket.project_id)
        .fetch_optional(&state.pool)
        .await?
    {
        let _ = sqlx::query("UPDATE tickets SET state_id = ?, updated_at = ? WHERE id = ?")
            .bind(&started_ws.id)
            .bind(&now)
            .bind(&ticket.id)
            .execute(&state.pool)
            .await;
        record_state_transition(
            &state.pool,
            &ticket.id,
            &ticket.project_id,
            current_ws.as_ref(),
            &started_ws,
            &principal.sub,
        )
        .await;
    }

    if let Some(ref br) = branch {
        let _ = upsert_dev_link(
            &state,
            &ticket,
            &project.git_provider,
            "branch",
            br,
            project.repo_binding.as_deref().unwrap_or(""),
            br,
            "",
            "open",
            &json!({ "agent_id": agent_id }),
        )
        .await;
    }

    let fresh = resolve_ticket(&state, &ticket.id).await?;
    let summary = hydrate_summaries(&state, vec![fresh.clone()])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::NotFound("ticket not found".into()))?;
    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "ticket.claimed",
            json!({ "agent_id": agent_id, "branch": branch, "expires_at": expires }),
        )
        .await;
    state.emit_and_dispatch(
        "ticket.claimed",
        Some(ticket.project_id),
        Some(ticket.project_key),
        Some(ticket.key_text),
        &principal.sub,
        json!({ "ticket": summary }),
    );
    Ok(Json(json!({ "ticket": summary })))
}

#[derive(Deserialize)]
pub struct HeartbeatBody {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default = "default_claim_ttl")]
    pub ttl_seconds: i64,
}

pub async fn heartbeat_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<HeartbeatBody>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let ttl = body.ttl_seconds.clamp(60, 86_400);
    let now_dt = chrono::Utc::now();
    let now = now_dt.to_rfc3339();
    let expires = (now_dt + chrono::Duration::seconds(ttl)).to_rfc3339();
    let agent_id = body
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let updated = sqlx::query(concat!(
        "UPDATE tickets SET claim_expires_at = ?, updated_at = ? ",
        "WHERE id = ? AND claim_expires_at IS NOT NULL AND claim_expires_at > ? ",
        "AND claimed_by = ? AND COALESCE(claim_agent_id, '') = COALESCE(?, '')"
    ))
    .bind(&expires)
    .bind(&now)
    .bind(&ticket.id)
    .bind(&now)
    .bind(&principal.sub)
    .bind(&agent_id)
    .execute(&state.pool)
    .await?
    .rows_affected();

    if updated == 0 {
        return Err(ApiError::Conflict(format!(
            "cannot extend lease on {}: you do not hold an active claim",
            ticket.key_text
        )));
    }
    Ok(Json(json!({
        "key": ticket.key_text,
        "claimed_by": principal.sub,
        "claim_agent_id": agent_id,
        "claim_expires_at": expires,
    })))
}

#[derive(Deserialize)]
pub struct ReleaseTicketBody {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub force: bool,
}

pub async fn release_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<ReleaseTicketBody>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let now = now_iso();
    let agent_id = body
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let updated = if body.force {
        if principal.admin {
            sqlx::query(
                "UPDATE tickets SET claimed_by = NULL, claim_agent_id = NULL, claim_branch = NULL, claimed_at = NULL, claim_expires_at = NULL, updated_at = ? WHERE id = ?",
            )
            .bind(&now)
            .bind(&ticket.id)
            .execute(&state.pool)
            .await?
            .rows_affected()
        } else {
            let active_other_user = ticket
                .claim_expires_at
                .as_deref()
                .is_some_and(|exp| exp > now.as_str())
                && ticket
                    .claimed_by
                    .as_deref()
                    .is_some_and(|owner| owner != principal.sub);
            if active_other_user {
                return Err(ApiError::Forbidden(
                    "only administrators can force-release another user's active claim".into(),
                ));
            }
            let rows = sqlx::query(concat!(
                "UPDATE tickets SET claimed_by = NULL, claim_agent_id = NULL, claim_branch = NULL, claimed_at = NULL, claim_expires_at = NULL, updated_at = ? ",
                "WHERE id = ? AND (claim_expires_at IS NULL OR claim_expires_at <= ? OR claimed_by = ?)"
            ))
            .bind(&now)
            .bind(&ticket.id)
            .bind(&now)
            .bind(&principal.sub)
            .execute(&state.pool)
            .await?
            .rows_affected();
            if rows == 0 {
                return Err(ApiError::Forbidden(
                    "only administrators can force-release another user's active claim".into(),
                ));
            }
            rows
        }
    } else {
        sqlx::query(concat!(
            "UPDATE tickets SET claimed_by = NULL, claim_agent_id = NULL, claim_branch = NULL, claimed_at = NULL, claim_expires_at = NULL, updated_at = ? ",
            "WHERE id = ? AND (claim_expires_at IS NULL OR claim_expires_at <= ? ",
            "OR (claimed_by = ? AND COALESCE(claim_agent_id, '') = COALESCE(?, '')))"
        ))
        .bind(&now)
        .bind(&ticket.id)
        .bind(&now)
        .bind(&principal.sub)
        .bind(&agent_id)
        .execute(&state.pool)
        .await?
        .rows_affected()
    };

    if updated == 0 {
        return Err(ApiError::Conflict(format!(
            "cannot release {}: held by another agent (pass force=true to override)",
            ticket.key_text
        )));
    }

    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "ticket.released",
            json!({ "force": body.force }),
        )
        .await;
    state.emit_and_dispatch(
        "ticket.released",
        Some(ticket.project_id),
        Some(ticket.project_key),
        Some(ticket.key_text.clone()),
        &principal.sub,
        json!({ "key": ticket.key_text }),
    );
    Ok(Json(json!({ "key": ticket.key_text, "released": true })))
}

#[derive(Deserialize)]
pub struct CloseTicketBody {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub resolution: Option<String>,
    #[serde(default)]
    pub force: bool,
}

pub async fn close_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<CloseTicketBody>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }
    let project = resolve_project(&state, &ticket.project_id).await?;
    require_bound_repo(&project)?;

    if project.require_checks_on_close != 0 && !body.force {
        crate::server::checks::ensure_required_checks_passed(&state.pool, &ticket.id).await?;
    }

    let done_ws: WorkflowState = sqlx::query_as(
        "SELECT * FROM workflow_states WHERE project_id = ? AND category = 'completed' ORDER BY position ASC LIMIT 1",
    )
    .bind(&ticket.project_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::BadRequest("project has no completed workflow state".into()))?;
    let prev_ws: Option<WorkflowState> =
        sqlx::query_as("SELECT * FROM workflow_states WHERE id = ?")
            .bind(&ticket.state_id)
            .fetch_optional(&state.pool)
            .await?;

    let now = now_iso();
    let reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let resolution = body
        .resolution
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| Some("done".into()));

    sqlx::query(concat!(
        "UPDATE tickets SET state_id = ?, close_reason = COALESCE(?, close_reason), resolution = ?, ",
        "completed_at = COALESCE(completed_at, ?), claimed_by = NULL, claim_agent_id = NULL, ",
        "claim_branch = NULL, claimed_at = NULL, claim_expires_at = NULL, updated_at = ? WHERE id = ?"
    ))
    .bind(&done_ws.id)
    .bind(&reason)
    .bind(&resolution)
    .bind(&now)
    .bind(&now)
    .bind(&ticket.id)
    .execute(&state.pool)
    .await?;

    if prev_ws.as_ref().map(|w| w.id.as_str()) != Some(done_ws.id.as_str()) {
        record_state_transition(
            &state.pool,
            &ticket.id,
            &ticket.project_id,
            prev_ws.as_ref(),
            &done_ws,
            &principal.sub,
        )
        .await;
    }

    // Find downstream tickets that this ticket blocked and that are now unblocked and ready.
    let raw_unlocked: Vec<TicketRow> = sqlx::query_as(concat!(
        "SELECT tt.* FROM ticket_links tl ",
        "JOIN tickets tt ON tt.id = tl.target_ticket_id ",
        "JOIN workflow_states tws ON tws.id = tt.state_id ",
        "WHERE tl.source_ticket_id = ? AND tl.kind = 'blocks' ",
        "AND tt.archived_at IS NULL AND tt.kind NOT IN ('plan', 'epic') ",
        "AND tws.category IN ('backlog', 'unstarted') ",
        "AND (tt.claim_expires_at IS NULL OR tt.claim_expires_at <= ?) ",
        "AND NOT EXISTS (",
        "SELECT 1 FROM ticket_links tl2 ",
        "JOIN tickets bt ON bt.id = tl2.source_ticket_id ",
        "JOIN workflow_states bws ON bws.id = bt.state_id ",
        "WHERE tl2.target_ticket_id = tt.id AND tl2.kind = 'blocks' ",
        "AND bt.archived_at IS NULL AND bws.category NOT IN ('completed', 'canceled')",
        ") ORDER BY COALESCE(tt.wave_index, 999999) ASC, tt.number ASC"
    ))
    .bind(&ticket.id)
    .bind(&now)
    .fetch_all(&state.pool)
    .await?;
    let mut unlocked_rows = Vec::with_capacity(raw_unlocked.len());
    for r in raw_unlocked {
        if principal.perm_for_project(&r.project_key).read
            && principal.can_view_ticket(&state.pool, &r).await
        {
            unlocked_rows.push(r);
        }
    }
    let unlocked_ready = hydrate_summaries(&state, unlocked_rows).await?;

    if project.storage_mode == "git" && crate::domain::git_store::project_has_bound_repo(&project) {
        let _ = crate::domain::git_store::commit_and_push_project_snapshot(
            &state.pool,
            &state.config.storage.local_dir,
            &state.config.integrations,
            &project,
            &principal.sub,
            &format!("desk: close {}", ticket.key_text),
        )
        .await;
    }

    let fresh = resolve_ticket(&state, &ticket.id).await?;
    let summary = hydrate_summaries(&state, vec![fresh])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::NotFound("ticket not found".into()))?;
    let unlocked_keys: Vec<String> = unlocked_ready
        .iter()
        .map(|s| s.ticket.key_text.clone())
        .collect();
    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "ticket.closed",
            json!({ "reason": reason, "unlocked_ready": unlocked_keys }),
        )
        .await;
    state.emit_and_dispatch(
        "ticket.closed",
        Some(ticket.project_id),
        Some(ticket.project_key),
        Some(ticket.key_text),
        &principal.sub,
        json!({ "ticket": summary, "unlocked_ready": unlocked_keys }),
    );
    Ok(Json(json!({
        "ticket": summary,
        "unlocked_ready": unlocked_ready,
    })))
}
