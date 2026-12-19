use chrono::Utc;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::{
    auth::AuthPrincipal,
    db::models::{Project, TicketRow, WorkflowState, WorkflowTransition},
    error::ApiError,
};

#[derive(Debug, Default)]
pub struct TransitionPostResult {
    pub set_resolution: Option<Option<String>>,
    pub set_assignee: Option<Option<String>>,
}

/// Validates a workflow transition against configured `workflow_transitions` rules, conditions, and validators.
pub async fn validate_transition(
    pool: &SqlitePool,
    project: &Project,
    ticket: &TicketRow,
    from_state: &WorkflowState,
    to_state: &WorkflowState,
    principal: &AuthPrincipal,
    incoming_resolution: Option<&str>,
) -> Result<TransitionPostResult, ApiError> {
    if from_state.id == to_state.id {
        return Ok(TransitionPostResult::default());
    }

    let rules: Vec<WorkflowTransition> = sqlx::query_as(
        "SELECT * FROM workflow_transitions WHERE project_id = ? AND to_state_id = ? AND (from_state_id IS NULL OR from_state_id = ?)",
    )
    .bind(&project.id)
    .bind(&to_state.id)
    .bind(&from_state.id)
    .fetch_all(pool)
    .await?;

    if rules.is_empty() {
        if project.enforce_transitions != 0 {
            return Err(ApiError::BadRequest(format!(
                "transition from '{}' to '{}' is not allowed by project workflow",
                from_state.name, to_state.name
            )));
        }
        return Ok(TransitionPostResult::default());
    }

    // Prefer exact from_state_id match over wildcard NULL match.
    let rule = rules
        .iter()
        .find(|r| r.from_state_id.as_deref() == Some(from_state.id.as_str()))
        .unwrap_or(&rules[0]);

    let cond: Value = serde_json::from_str(&rule.conditions_json).unwrap_or(json!({}));
    if cond
        .get("only_assignee")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && !principal.admin
        && ticket.assignee.as_deref() != Some(principal.sub.as_str())
    {
        return Err(ApiError::Forbidden(
            "only the ticket assignee or an admin can perform this transition".into(),
        ));
    }
    if cond
        .get("only_admin")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && !principal.perm_for_project(&project.key).admin
    {
        return Err(ApiError::Forbidden(
            "project admin role required for this transition".into(),
        ));
    }
    if cond
        .get("no_open_blockers")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let open_blockers: i64 = sqlx::query_scalar(concat!(
            "SELECT COUNT(*) FROM ticket_links tl ",
            "JOIN tickets blk ON blk.id = tl.source_ticket_id ",
            "JOIN workflow_states ws ON ws.id = blk.state_id ",
            "WHERE tl.target_ticket_id = ? AND tl.kind = 'blocks' AND ws.category NOT IN ('completed', 'canceled')"
        ))
        .bind(&ticket.id)
        .fetch_one(pool)
        .await?;
        if open_blockers > 0 {
            return Err(ApiError::BadRequest(format!(
                "cannot transition while {open_blockers} blocking ticket(s) remain open"
            )));
        }
    }

    let val: Value = serde_json::from_str(&rule.validators_json).unwrap_or(json!({}));
    if let Some(req_fields) = val.get("require_fields").and_then(Value::as_array) {
        let effective_res = incoming_resolution.or(ticket.resolution.as_deref());
        for f in req_fields.iter().filter_map(Value::as_str) {
            let missing = match f {
                "assignee" => ticket.assignee.as_deref().is_none_or(|s| s.is_empty()),
                "estimate_points" => ticket.estimate_points.is_none(),
                "due_at" => ticket.due_at.as_deref().is_none_or(|s| s.is_empty()),
                "resolution" => effective_res.is_none_or(|s| s.is_empty()),
                "description_md" => ticket.description_md.trim().is_empty(),
                slug => {
                    let has_val: i64 = sqlx::query_scalar(concat!(
                        "SELECT COUNT(*) FROM ticket_custom_values tcv ",
                        "JOIN custom_fields cf ON cf.id = tcv.field_id ",
                        "WHERE tcv.ticket_id = ? AND cf.slug = ? AND tcv.value_json NOT IN ('null', '\"\"', '[]')"
                    ))
                    .bind(&ticket.id)
                    .bind(slug)
                    .fetch_one(pool)
                    .await?;
                    has_val == 0
                }
            };
            if missing {
                return Err(ApiError::BadRequest(format!(
                    "transition to '{}' requires field '{f}'",
                    to_state.name
                )));
            }
        }
    }
    if val
        .get("require_checklist_done")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let open_items: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ticket_checklists WHERE ticket_id = ? AND done = 0",
        )
        .bind(&ticket.id)
        .fetch_one(pool)
        .await?;
        if open_items > 0 {
            return Err(ApiError::BadRequest(format!(
                "transition to '{}' requires all checklist items completed ({open_items} remaining)",
                to_state.name
            )));
        }
    }

    let post: Value = serde_json::from_str(&rule.post_functions_json).unwrap_or(json!({}));
    let mut out = TransitionPostResult::default();
    if let Some(res) = post.get("set_resolution").and_then(Value::as_str) {
        out.set_resolution = Some(if res.is_empty() {
            None
        } else {
            Some(res.to_owned())
        });
    }
    if post
        .get("assign_to_actor")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        out.set_assignee = Some(Some(principal.sub.clone()));
    } else if post
        .get("clear_assignee")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        out.set_assignee = Some(None);
    }

    Ok(out)
}

/// Logs a workflow state transition for CFD, Cycle Time, Lead Time, and DQL history queries.
pub async fn record_state_transition(
    pool: &SqlitePool,
    ticket_id: &str,
    project_id: &str,
    from: Option<&WorkflowState>,
    to: &WorkflowState,
    actor: &str,
) {
    let _ = sqlx::query(concat!(
        "INSERT INTO state_transitions_log ",
        "(id, ticket_id, project_id, from_state_id, to_state_id, from_slug, to_slug, from_category, to_category, actor, transitioned_at) ",
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ))
    .bind(Uuid::now_v7().to_string())
    .bind(ticket_id)
    .bind(project_id)
    .bind(from.map(|s| s.id.as_str()))
    .bind(&to.id)
    .bind(from.map(|s| s.slug.as_str()).unwrap_or(""))
    .bind(&to.slug)
    .bind(from.map(|s| s.category.as_str()).unwrap_or(""))
    .bind(&to.category)
    .bind(actor)
    .bind(Utc::now().to_rfc3339())
    .execute(pool)
    .await;
}
