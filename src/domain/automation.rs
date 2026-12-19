use chrono::Utc;
use glob::Pattern;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::db::models::{AutomationRule, TicketRow, WorkflowState};

pub const MAX_AUTOMATION_DEPTH: u8 = 3;

#[derive(Debug, Clone, Default)]
pub struct AutomationContext {
    pub repo: Option<String>,
    pub branch: Option<String>,
    pub ci_status: Option<String>,
}

/// Evaluates enabled project automation rules for `trigger_event` against `ticket`.
pub async fn evaluate_rules(
    pool: &SqlitePool,
    trigger_event: &str,
    ticket: &TicketRow,
    ctx: &AutomationContext,
    depth: u8,
) -> Vec<String> {
    if depth >= MAX_AUTOMATION_DEPTH {
        return Vec::new();
    }
    let rules: Vec<AutomationRule> = sqlx::query_as(
        "SELECT * FROM automation_rules WHERE project_id = ? AND enabled = 1 AND (trigger_event = ? OR trigger_event = '*') ORDER BY created_at ASC",
    )
    .bind(&ticket.project_id)
    .bind(trigger_event)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    if rules.is_empty() {
        return Vec::new();
    }

    let state_cat: String = sqlx::query_scalar("SELECT category FROM workflow_states WHERE id = ?")
        .bind(&ticket.state_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let labels: Vec<String> = sqlx::query_scalar(
        "SELECT lower(l.name) FROM labels l JOIN ticket_labels tl ON tl.label_id = l.id WHERE tl.ticket_id = ?",
    )
    .bind(&ticket.id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut fired = Vec::new();
    for rule in rules {
        let cond: Value = serde_json::from_str(&rule.condition_json).unwrap_or(json!({}));
        if !matches_condition(&cond, ticket, &state_cat, &labels, ctx) {
            continue;
        }
        let act: Value = serde_json::from_str(&rule.action_json).unwrap_or(json!({}));
        if apply_action(pool, &rule, &act, ticket).await {
            fired.push(rule.name.clone());
            let _ = sqlx::query(
                "INSERT INTO activity_log (id, project_id, ticket_id, actor, action, detail_json, created_at) VALUES (?, ?, ?, 'automation', 'automation.fired', ?, ?)",
            )
            .bind(Uuid::now_v7().to_string())
            .bind(&ticket.project_id)
            .bind(&ticket.id)
            .bind(json!({ "rule_id": rule.id, "rule_name": rule.name, "trigger": trigger_event, "action_type": rule.action_type }).to_string())
            .bind(Utc::now().to_rfc3339())
            .execute(pool)
            .await;
        }
    }
    fired
}

fn matches_condition(
    cond: &Value,
    ticket: &TicketRow,
    state_cat: &str,
    labels: &[String],
    ctx: &AutomationContext,
) -> bool {
    let Some(obj) = cond.as_object() else {
        return true;
    };
    if let Some(k) = obj.get("kind").and_then(Value::as_str)
        && !ticket.kind.eq_ignore_ascii_case(k)
    {
        return false;
    }
    if let Some(p) = obj.get("priority").and_then(Value::as_str)
        && !ticket.priority.eq_ignore_ascii_case(p)
    {
        return false;
    }
    if let Some(sc) = obj.get("state_category").and_then(Value::as_str)
        && !state_cat.eq_ignore_ascii_case(sc)
    {
        return false;
    }
    if let Some(lbl) = obj.get("label").and_then(Value::as_str)
        && !labels.iter().any(|l| l == &lbl.to_ascii_lowercase())
    {
        return false;
    }
    if let Some(unassigned) = obj.get("assignee_empty").and_then(Value::as_bool)
        && unassigned != ticket.assignee.is_none()
    {
        return false;
    }
    if let Some(repo_pat) = obj.get("repo").and_then(Value::as_str) {
        let Some(ref actual) = ctx.repo else {
            return false;
        };
        if !Pattern::new(repo_pat).is_ok_and(|p| p.matches(actual)) {
            return false;
        }
    }
    if let Some(br_pat) = obj.get("branch_glob").and_then(Value::as_str) {
        let Some(ref actual) = ctx.branch else {
            return false;
        };
        if !Pattern::new(br_pat).is_ok_and(|p| p.matches(actual)) {
            return false;
        }
    }
    if let Some(ci) = obj.get("ci_status").and_then(Value::as_str)
        && ctx.ci_status.as_deref() != Some(ci)
    {
        return false;
    }
    true
}

async fn apply_action(
    pool: &SqlitePool,
    rule: &AutomationRule,
    act: &Value,
    ticket: &TicketRow,
) -> bool {
    let now = Utc::now().to_rfc3339();
    match rule.action_type.as_str() {
        "transition_state" => {
            let Some(target) = act.get("state").and_then(Value::as_str) else {
                return false;
            };
            let lower = target.to_ascii_lowercase();
            let ws: Option<WorkflowState> = sqlx::query_as(
                "SELECT * FROM workflow_states WHERE project_id = ? AND (id = ? OR lower(slug) = ? OR lower(category) = ?) ORDER BY position ASC LIMIT 1",
            )
            .bind(&ticket.project_id)
            .bind(target)
            .bind(&lower)
            .bind(&lower)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            let Some(ws) = ws else {
                return false;
            };
            if ws.id == ticket.state_id {
                return false;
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
            .execute(pool)
            .await
            .is_ok()
        }
        "set_assignee" => {
            let assignee = act.get("assignee").and_then(Value::as_str);
            sqlx::query("UPDATE tickets SET assignee = ?, updated_at = ? WHERE id = ?")
                .bind(assignee)
                .bind(&now)
                .bind(&ticket.id)
                .execute(pool)
                .await
                .is_ok()
        }
        "set_priority" => {
            let Some(prio) = act.get("priority").and_then(Value::as_str) else {
                return false;
            };
            sqlx::query("UPDATE tickets SET priority = ?, updated_at = ? WHERE id = ?")
                .bind(prio)
                .bind(&now)
                .bind(&ticket.id)
                .execute(pool)
                .await
                .is_ok()
        }
        "add_label" => {
            let Some(lbl_name) = act.get("label").and_then(Value::as_str) else {
                return false;
            };
            let existing: Option<String> = sqlx::query_scalar(
                "SELECT id FROM labels WHERE (project_id = ? OR project_id IS NULL) AND lower(name) = ?",
            )
            .bind(&ticket.project_id)
            .bind(lbl_name.to_ascii_lowercase())
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            let lid = match existing {
                Some(id) => id,
                None => {
                    let id = Uuid::now_v7().to_string();
                    let _ = sqlx::query(
                        "INSERT INTO labels (id, project_id, name, color, description) VALUES (?, ?, ?, '#6366f1', '')",
                    )
                    .bind(&id)
                    .bind(&ticket.project_id)
                    .bind(lbl_name.trim())
                    .execute(pool)
                    .await;
                    id
                }
            };
            sqlx::query("INSERT OR IGNORE INTO ticket_labels (ticket_id, label_id) VALUES (?, ?)")
                .bind(&ticket.id)
                .bind(&lid)
                .execute(pool)
                .await
                .is_ok()
        }
        "add_comment" => {
            let Some(body) = act.get("body_md").and_then(Value::as_str) else {
                return false;
            };
            sqlx::query(
                "INSERT INTO comments (id, ticket_id, author, body_md, edited, created_at, updated_at) VALUES (?, ?, 'automation', ?, 0, ?, ?)",
            )
            .bind(Uuid::now_v7().to_string())
            .bind(&ticket.id)
            .bind(body)
            .bind(&now)
            .bind(&now)
            .execute(pool)
            .await
            .is_ok()
        }
        "add_watcher" => {
            let Some(sub) = act.get("user").and_then(Value::as_str) else {
                return false;
            };
            sqlx::query(
                "INSERT OR IGNORE INTO watchers (ticket_id, user_sub, created_at) VALUES (?, ?, ?)",
            )
            .bind(&ticket.id)
            .bind(sub)
            .bind(&now)
            .execute(pool)
            .await
            .is_ok()
        }
        "notify" => {
            let Some(recipient) = act.get("recipient").and_then(Value::as_str) else {
                return false;
            };
            let msg = act
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or(&rule.name);
            sqlx::query(
                "INSERT INTO notifications (id, recipient, ticket_id, ticket_key, kind, actor, title, body, created_at) VALUES (?, ?, ?, ?, 'automation', 'automation', ?, ?, ?)",
            )
            .bind(Uuid::now_v7().to_string())
            .bind(recipient)
            .bind(&ticket.id)
            .bind(&ticket.key_text)
            .bind(format!("[{}] {}", ticket.key_text, rule.name))
            .bind(msg)
            .bind(&now)
            .execute(pool)
            .await
            .is_ok()
        }
        _ => false,
    }
}
