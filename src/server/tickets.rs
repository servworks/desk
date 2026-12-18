use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::atomic::Ordering,
};

use axum::{
    Json,
    body::Body,
    extract::{ConnectInfo, Multipart, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::QueryBuilder;
use uuid::Uuid;

use crate::{
    db::models::{
        ActivityEntry, Attachment, ChecklistItem, CommentRow, CommentView, CustomFieldValue,
        DevLink, Label, ReactionSummary, TicketLinkView, TicketRow, TicketSummary, WorkflowState,
        Worklog,
    },
    domain::{
        dql::{parse_dql, push_expr_sql, push_sort_sql},
        lexorank::{needs_rebalance, rank_between, rebalance_ranks},
        workflow::{
            check_no_blocks_cycle, check_no_parent_cycle, extract_user_mentions, validate_kind,
            validate_link_kind, validate_priority,
        },
    },
    error::{ApiError, ApiResult},
    server::{
        projects::resolve_project,
        state::{AppState, now_iso},
    },
};

pub async fn resolve_ticket(state: &AppState, key_or_id: &str) -> ApiResult<TicketRow> {
    let trimmed = key_or_id.trim();
    let upper = trimmed.to_ascii_uppercase();
    sqlx::query_as::<_, TicketRow>("SELECT * FROM tickets WHERE upper(key_text) = ? OR id = ?")
        .bind(&upper)
        .bind(trimmed)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("ticket {key_or_id:?} not found")))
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

pub async fn hydrate_summaries(
    state: &AppState,
    rows: Vec<TicketRow>,
) -> ApiResult<Vec<TicketSummary>> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let state_ids: Vec<&str> = rows.iter().map(|r| r.state_id.as_str()).collect();
    let mut state_map: HashMap<String, WorkflowState> = HashMap::new();
    for sid in state_ids {
        if !state_map.contains_key(sid)
            && let Ok(ws) =
                sqlx::query_as::<_, WorkflowState>("SELECT * FROM workflow_states WHERE id = ?")
                    .bind(sid)
                    .fetch_one(&state.pool)
                    .await
        {
            state_map.insert(sid.to_owned(), ws);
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
        let dev_links: Vec<DevLink> = sqlx::query_as(
            "SELECT * FROM dev_links WHERE ticket_id = ? ORDER BY updated_at DESC LIMIT 8",
        )
        .bind(&t.id)
        .fetch_all(&state.pool)
        .await?;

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
            subtask_total: sub_total,
            subtask_done: sub_done,
            comment_count,
            dev_links,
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
        principal.require_project_read(&p.key)?;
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
    let visible: Vec<TicketRow> = rows
        .into_iter()
        .filter(|r| principal.perm_for_project(&r.project_key).read)
        .collect();
    let summaries = hydrate_summaries(&state, visible).await?;
    Ok(Json(summaries))
}

#[derive(Deserialize)]
pub struct CreateTicketBody {
    pub project: String,
    pub title: String,
    #[serde(default)]
    pub description_md: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default = "default_prio")]
    pub priority: String,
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
    pub due_at: Option<String>,
    #[serde(default)]
    pub sla_breach_at: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub checklist: Vec<String>,
    #[serde(default)]
    pub custom_fields: BTreeMap<String, Value>,
}

fn default_kind() -> String {
    "task".into()
}
fn default_prio() -> String {
    "medium".into()
}

pub async fn create_ticket(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateTicketBody>,
) -> ApiResult<(StatusCode, Json<TicketSummary>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &body.project).await?;
    principal.require_project_write(&project.key)?;

    let title = body.title.trim();
    if title.is_empty() {
        return Err(ApiError::BadRequest("ticket title is required".into()));
    }
    let kind = validate_kind(&body.kind).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let priority =
        validate_priority(&body.priority).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let ws = resolve_state_for_project(&state, &project.id, body.state.as_deref()).await?;

    let parent_id = if let Some(ref p_ref) = body.parent {
        let parent = resolve_ticket(&state, p_ref).await?;
        Some(parent.id)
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
        title: title.to_owned(),
        description_md: body.description_md.clone(),
        state_id: ws.id.clone(),
        priority,
        assignee: body.assignee.filter(|s| !s.trim().is_empty()),
        reporter: principal.sub.clone(),
        parent_id,
        cycle_id: body.cycle_id.filter(|s| !s.trim().is_empty()),
        milestone_id: body.milestone_id.filter(|s| !s.trim().is_empty()),
        estimate_points: body.estimate_points,
        due_at: body.due_at.filter(|s| !s.trim().is_empty()),
        sla_breach_at: body.sla_breach_at.filter(|s| !s.trim().is_empty()),
        snoozed_until: None,
        board_rank,
        archived_at: None,
        created_at: now.clone(),
        updated_at: now.clone(),
        completed_at,
    };

    sqlx::query(
        concat!(
            "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, description_md, ",
            "state_id, priority, assignee, reporter, parent_id, cycle_id, milestone_id, estimate_points, ",
            "due_at, sla_breach_at, board_rank, created_at, updated_at, completed_at) ",
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ),
    )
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
    .bind(&ticket.due_at)
    .bind(&ticket.sla_breach_at)
    .bind(&ticket.board_rank)
    .bind(&ticket.created_at)
    .bind(&ticket.updated_at)
    .bind(&ticket.completed_at)
    .execute(&mut *tx)
    .await?;

    for lbl_ref in &body.labels {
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

    for (idx, item) in body.checklist.iter().enumerate() {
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

    for (slug, val) in &body.custom_fields {
        if let Some(fid) = sqlx::query_scalar::<_, String>(
            "SELECT id FROM custom_fields WHERE project_id = ? AND (slug = ? OR id = ?)",
        )
        .bind(&project.id)
        .bind(slug)
        .bind(slug)
        .fetch_optional(&mut *tx)
        .await?
        {
            sqlx::query(
                "INSERT INTO ticket_custom_values (ticket_id, field_id, value_json) VALUES (?, ?, ?) ON CONFLICT(ticket_id, field_id) DO UPDATE SET value_json = excluded.value_json",
            )
            .bind(&ticket.id)
            .bind(&fid)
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

    let summary = hydrate_summaries(&state, vec![ticket])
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
    let custom_values = load_custom_values(state, &ticket.id).await?;
    let activity: Vec<ActivityEntry> = sqlx::query_as(
        "SELECT * FROM activity_log WHERE ticket_id = ? ORDER BY created_at DESC LIMIT 50",
    )
    .bind(&ticket.id)
    .fetch_all(&state.pool)
    .await?;

    Ok(json!({
        "ticket": summary,
        "parent": parent,
        "subtasks": subtask_summaries,
        "checklist": checklist,
        "comments": comments,
        "links": links,
        "attachments": attachments,
        "dev_links": dev_links,
        "worklogs": worklogs,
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
    pub assignee: Option<Option<String>>,
    pub parent: Option<Option<String>>,
    pub cycle_id: Option<Option<String>>,
    pub milestone_id: Option<Option<String>>,
    pub estimate_points: Option<Option<f64>>,
    pub due_at: Option<Option<String>>,
    pub sla_breach_at: Option<Option<String>>,
    pub archived: Option<bool>,
    pub labels: Option<Vec<String>>,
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
    principal.require_project_write(&ticket.project_key)?;

    let mut changes = serde_json::Map::new();
    let old_assignee = ticket.assignee.clone();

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
    if let Some(ref s) = body.state {
        let ws = resolve_state_for_project(&state, &ticket.project_id, Some(s)).await?;
        ticket.state_id = ws.id;
        ticket.completed_at = if ws.category == "completed" {
            Some(now_iso())
        } else {
            None
        };
        changes.insert("state".into(), json!(ws.slug));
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
    if let Some(d) = body.due_at {
        ticket.due_at = d.filter(|s| !s.trim().is_empty());
    }
    if let Some(s) = body.sla_breach_at {
        ticket.sla_breach_at = s.filter(|v| !v.trim().is_empty());
    }
    if let Some(arch) = body.archived {
        ticket.archived_at = if arch { Some(now_iso()) } else { None };
    }
    ticket.updated_at = now_iso();

    sqlx::query(
        concat!(
            "UPDATE tickets SET title = ?, description_md = ?, kind = ?, priority = ?, state_id = ?, ",
            "assignee = ?, parent_id = ?, cycle_id = ?, milestone_id = ?, estimate_points = ?, ",
            "due_at = ?, sla_breach_at = ?, archived_at = ?, updated_at = ?, completed_at = ? WHERE id = ?"
        ),
    )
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
    .bind(&ticket.due_at)
    .bind(&ticket.sla_breach_at)
    .bind(&ticket.archived_at)
    .bind(&ticket.updated_at)
    .bind(&ticket.completed_at)
    .bind(&ticket.id)
    .execute(&state.pool)
    .await?;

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

    if let Some(cfs) = body.custom_fields {
        for (slug, val) in cfs {
            if let Some(fid) = sqlx::query_scalar::<_, String>(
                "SELECT id FROM custom_fields WHERE project_id = ? AND (slug = ? OR id = ?)",
            )
            .bind(&ticket.project_id)
            .bind(&slug)
            .bind(&slug)
            .fetch_optional(&state.pool)
            .await?
            {
                sqlx::query(
                    "INSERT INTO ticket_custom_values (ticket_id, field_id, value_json) VALUES (?, ?, ?) ON CONFLICT(ticket_id, field_id) DO UPDATE SET value_json = excluded.value_json",
                )
                .bind(&ticket.id)
                .bind(&fid)
                .bind(val.to_string())
                .execute(&state.pool)
                .await?;
            }
        }
    }

    if ticket.assignee != old_assignee
        && let Some(ref new_a) = ticket.assignee
    {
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

    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "ticket.updated",
            Value::Object(changes),
        )
        .await;

    let project_id = ticket.project_id.clone();
    let project_key = ticket.project_key.clone();
    let ticket_key = ticket.key_text.clone();
    let summary = hydrate_summaries(&state, vec![ticket])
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
    principal.require_project_write(&ticket.project_key)?;

    let ws = resolve_state_for_project(&state, &ticket.project_id, Some(&body.state)).await?;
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
        "UPDATE tickets SET state_id = ?, board_rank = ?, updated_at = ?, completed_at = ? WHERE id = ?",
    )
    .bind(&ticket.state_id)
    .bind(&ticket.board_rank)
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
            json!({ "state": ws.slug, "board_rank": ticket.board_rank }),
        )
        .await;

    let project_id = ticket.project_id.clone();
    let project_key = ticket.project_key.clone();
    let ticket_key = ticket.key_text.clone();
    let summary = hydrate_summaries(&state, vec![ticket])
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
    pub assignee: Option<Option<String>>,
    pub cycle_id: Option<Option<String>>,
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
        if let Some(ref s) = body.state {
            let ws = resolve_state_for_project(&state, &ticket.project_id, Some(s)).await?;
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
    if let Some(ref assignee) = ticket.assignee {
        state
            .notify(
                assignee,
                Some(&ticket.id),
                Some(&ticket.key_text),
                "comment",
                &principal.sub,
                &format!("New comment on {}", ticket.key_text),
                &row.body_md,
            )
            .await;
    }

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
    sqlx::query(
        concat!(
            "INSERT INTO dev_links (id, ticket_id, provider, kind, external_id, repo, title, url, status, metadata_json, created_at, updated_at) ",
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ",
            "ON CONFLICT(ticket_id, provider, kind, external_id) DO UPDATE SET ",
            "repo = excluded.repo, title = excluded.title, url = excluded.url, status = excluded.status, ",
            "metadata_json = excluded.metadata_json, updated_at = excluded.updated_at"
        ),
    )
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

// --- Attachments (local FS or silo S3) ---

pub async fn list_attachments(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<Attachment>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    let rows =
        sqlx::query_as("SELECT * FROM attachments WHERE ticket_id = ? ORDER BY created_at DESC")
            .bind(&ticket.id)
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(rows))
}

pub async fn upload_attachment(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    mut multipart: Multipart,
) -> ApiResult<(StatusCode, Json<Attachment>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;

    let max_bytes = state.config.storage.max_attachment_bytes;
    let mut file_name = "attachment.bin".to_owned();
    let mut content_type = "application/octet-stream".to_owned();
    let mut payload: Option<Vec<u8>> = None;

    if let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::BadRequest(format!("invalid multipart form: {e}")))?
    {
        if let Some(name) = field.file_name()
            && !name.trim().is_empty()
        {
            file_name = name
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("attachment.bin")
                .to_owned();
        }
        if let Some(ct) = field.content_type() {
            content_type = ct.to_owned();
        }
        let bytes = field
            .bytes()
            .await
            .map_err(|e| ApiError::BadRequest(format!("reading multipart field: {e}")))?;
        if bytes.len() > max_bytes {
            return Err(ApiError::PayloadTooLarge(format!(
                "attachment exceeds limit of {max_bytes} bytes"
            )));
        }
        payload = Some(bytes.to_vec());
    }

    let data = payload.ok_or_else(|| ApiError::BadRequest("missing file field".into()))?;
    let stored = state.store.put(&data, &content_type).await?;
    let att = Attachment {
        id: Uuid::now_v7().to_string(),
        ticket_id: ticket.id.clone(),
        filename: file_name,
        content_type,
        size_bytes: stored.size_bytes,
        sha256: stored.sha256,
        storage_backend: stored.backend.to_owned(),
        storage_key: stored.storage_key,
        uploaded_by: principal.sub.clone(),
        created_at: now_iso(),
    };
    sqlx::query(
        concat!(
            "INSERT INTO attachments (id, ticket_id, filename, content_type, size_bytes, sha256, storage_backend, storage_key, uploaded_by, created_at) ",
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ),
    )
    .bind(&att.id)
    .bind(&att.ticket_id)
    .bind(&att.filename)
    .bind(&att.content_type)
    .bind(att.size_bytes)
    .bind(&att.sha256)
    .bind(&att.storage_backend)
    .bind(&att.storage_key)
    .bind(&att.uploaded_by)
    .bind(&att.created_at)
    .execute(&state.pool)
    .await?;

    Ok((StatusCode::CREATED, Json(att)))
}

pub async fn download_attachment(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, att_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    let att: Attachment =
        sqlx::query_as("SELECT * FROM attachments WHERE id = ? AND ticket_id = ?")
            .bind(&att_id)
            .bind(&ticket.id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("attachment not found".into()))?;
    let bytes = state.store.get(&att.storage_key).await?;
    let safe_name = att.filename.replace(['"', '\r', '\n'], "_");
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, att.content_type)
        .header(
            header::CONTENT_DISPOSITION,
            format!("inline; filename=\"{safe_name}\""),
        )
        .body(Body::from(bytes))
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(resp)
}

pub async fn delete_attachment(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((key, att_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_write(&ticket.project_key)?;
    let att: Attachment =
        sqlx::query_as("SELECT * FROM attachments WHERE id = ? AND ticket_id = ?")
            .bind(&att_id)
            .bind(&ticket.id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("attachment not found".into()))?;
    sqlx::query("DELETE FROM attachments WHERE id = ?")
        .bind(&att.id)
        .execute(&state.pool)
        .await?;
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM attachments WHERE storage_key = ?")
            .bind(&att.storage_key)
            .fetch_one(&state.pool)
            .await?;
    if remaining == 0 {
        let _ = state.store.delete(&att.storage_key).await;
    }
    Ok(Json(json!({ "deleted": att.id })))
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
    if body.minutes <= 0 {
        return Err(ApiError::BadRequest("minutes must be positive".into()));
    }
    let wl = Worklog {
        id: Uuid::now_v7().to_string(),
        ticket_id: ticket.id,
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
    Ok((StatusCode::CREATED, Json(wl)))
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
