use chrono::{DateTime, Utc};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::db::models::{SlaPolicy, SlaStatusView, TicketRow, TicketSlaState};

fn parse_ts(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

fn current_elapsed_mins(st: &TicketSlaState, now: DateTime<Utc>) -> i64 {
    if st.resolved_at.is_some() || st.paused_at.is_some() {
        return st.elapsed_mins;
    }
    let anchor = parse_ts(&st.updated_at).or_else(|| parse_ts(&st.started_at));
    let delta = anchor.map(|t| (now - t).num_minutes().max(0)).unwrap_or(0);
    st.elapsed_mins.saturating_add(delta)
}

/// Attaches matching enabled SLA policies to a ticket if not already attached.
pub async fn sync_ticket_slas(pool: &SqlitePool, ticket: &TicketRow, state_category: &str) {
    let policies: Vec<SlaPolicy> = sqlx::query_as(
        "SELECT * FROM sla_policies WHERE project_id = ? AND enabled = 1 ORDER BY created_at ASC",
    )
    .bind(&ticket.project_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let now = Utc::now();
    let now_str = now.to_rfc3339();

    for pol in policies {
        if !policy_matches_ticket(&pol.match_dql, ticket) {
            continue;
        }
        let pause_cats: Vec<String> =
            serde_json::from_str(&pol.pause_categories_json).unwrap_or_default();
        let should_pause = pause_cats
            .iter()
            .any(|c| c.eq_ignore_ascii_case(state_category));
        let is_resolved = matches!(state_category, "completed" | "canceled");

        let existing: Option<TicketSlaState> =
            sqlx::query_as("SELECT * FROM ticket_sla_state WHERE ticket_id = ? AND policy_id = ?")
                .bind(&ticket.id)
                .bind(&pol.id)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();

        match existing {
            None => {
                let paused_at = if should_pause {
                    Some(now_str.clone())
                } else {
                    None
                };
                let resolved_at = if is_resolved {
                    Some(now_str.clone())
                } else {
                    None
                };
                let _ = sqlx::query(concat!(
                    "INSERT OR IGNORE INTO ticket_sla_state ",
                    "(ticket_id, policy_id, started_at, paused_at, elapsed_mins, resolved_at, updated_at) ",
                    "VALUES (?, ?, ?, ?, 0, ?, ?)"
                ))
                .bind(&ticket.id)
                .bind(&pol.id)
                .bind(&now_str)
                .bind(&paused_at)
                .bind(&resolved_at)
                .bind(&now_str)
                .execute(pool)
                .await;
            }
            Some(mut st) => {
                let elapsed = current_elapsed_mins(&st, now);
                st.elapsed_mins = elapsed;
                if is_resolved && st.resolved_at.is_none() {
                    st.resolved_at = Some(now_str.clone());
                    st.paused_at = None;
                } else if !is_resolved {
                    st.resolved_at = None;
                    if should_pause && st.paused_at.is_none() {
                        st.paused_at = Some(now_str.clone());
                    } else if !should_pause && st.paused_at.is_some() {
                        st.paused_at = None;
                    }
                }
                let breach_resp = pol
                    .first_response_mins
                    .is_some_and(|m| st.first_responded_at.is_none() && st.elapsed_mins > m);
                let breach_res = pol
                    .resolution_mins
                    .is_some_and(|m| st.resolved_at.is_none() && st.elapsed_mins > m);
                let _ = sqlx::query(concat!(
                    "UPDATE ticket_sla_state SET elapsed_mins = ?, paused_at = ?, resolved_at = ?, ",
                    "breached_response = MAX(breached_response, ?), breached_resolution = MAX(breached_resolution, ?), ",
                    "updated_at = ? WHERE ticket_id = ? AND policy_id = ?"
                ))
                .bind(st.elapsed_mins)
                .bind(&st.paused_at)
                .bind(&st.resolved_at)
                .bind(if breach_resp { 1 } else { 0 })
                .bind(if breach_res { 1 } else { 0 })
                .bind(&now_str)
                .bind(&ticket.id)
                .bind(&pol.id)
                .execute(pool)
                .await;
            }
        }
    }
}

/// Marks first response timestamp on a ticket's SLA states when a non-reporter comments.
pub async fn mark_first_response(pool: &SqlitePool, ticket_id: &str) {
    let now = Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "UPDATE ticket_sla_state SET first_responded_at = ? WHERE ticket_id = ? AND first_responded_at IS NULL",
    )
    .bind(&now)
    .bind(ticket_id)
    .execute(pool)
    .await;
}

/// Computes the primary live SLA countdown badge for a ticket.
pub async fn compute_sla_view(pool: &SqlitePool, ticket_id: &str) -> Option<SlaStatusView> {
    let row: Option<(SlaPolicy, TicketSlaState)> = {
        let state: Option<TicketSlaState> = sqlx::query_as(
            "SELECT * FROM ticket_sla_state WHERE ticket_id = ? ORDER BY breached_resolution DESC, breached_response DESC LIMIT 1",
        )
        .bind(ticket_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        if let Some(st) = state {
            let pol: Option<SlaPolicy> = sqlx::query_as("SELECT * FROM sla_policies WHERE id = ?")
                .bind(&st.policy_id)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
            pol.map(|p| (p, st))
        } else {
            None
        }
    };
    let (pol, st) = row?;
    let elapsed = current_elapsed_mins(&st, Utc::now());
    let rem_resp = pol
        .first_response_mins
        .filter(|_| st.first_responded_at.is_none())
        .map(|m| m - elapsed);
    let rem_res = pol
        .resolution_mins
        .filter(|_| st.resolved_at.is_none())
        .map(|m| m - elapsed);
    let breached = st.breached_response != 0
        || st.breached_resolution != 0
        || rem_resp.is_some_and(|r| r < 0)
        || rem_res.is_some_and(|r| r < 0);
    Some(SlaStatusView {
        policy_name: pol.name,
        remaining_response_mins: rem_resp,
        remaining_resolution_mins: rem_res,
        paused: st.paused_at.is_some(),
        breached,
    })
}

/// Evaluates all open ticket SLA clocks and emits breach notifications for newly breached tickets.
pub async fn sweep_sla_breaches(pool: &SqlitePool) -> usize {
    let states: Vec<TicketSlaState> = sqlx::query_as(
        "SELECT * FROM ticket_sla_state WHERE resolved_at IS NULL AND paused_at IS NULL",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let mut newly_breached = 0;

    for st in states {
        let Ok(pol) = sqlx::query_as::<_, SlaPolicy>("SELECT * FROM sla_policies WHERE id = ?")
            .bind(&st.policy_id)
            .fetch_one(pool)
            .await
        else {
            continue;
        };
        let elapsed = current_elapsed_mins(&st, now);
        let resp_breach = pol
            .first_response_mins
            .is_some_and(|m| st.first_responded_at.is_none() && elapsed > m);
        let res_breach = pol.resolution_mins.is_some_and(|m| elapsed > m);
        let was_breached = st.breached_response != 0 || st.breached_resolution != 0;

        if (resp_breach && st.breached_response == 0) || (res_breach && st.breached_resolution == 0)
        {
            let _ = sqlx::query(concat!(
                "UPDATE ticket_sla_state SET elapsed_mins = ?, breached_response = ?, breached_resolution = ?, updated_at = ? ",
                "WHERE ticket_id = ? AND policy_id = ?"
            ))
            .bind(elapsed)
            .bind(if resp_breach || st.breached_response != 0 { 1 } else { 0 })
            .bind(if res_breach || st.breached_resolution != 0 { 1 } else { 0 })
            .bind(&now_str)
            .bind(&st.ticket_id)
            .bind(&st.policy_id)
            .execute(pool)
            .await;

            if !was_breached {
                newly_breached += 1;
                if let Ok(t) = sqlx::query_as::<_, TicketRow>("SELECT * FROM tickets WHERE id = ?")
                    .bind(&st.ticket_id)
                    .fetch_one(pool)
                    .await
                    && let Some(ref recipient) = t.assignee
                {
                    let _ = sqlx::query(
                        "INSERT INTO notifications (id, recipient, ticket_id, ticket_key, kind, actor, title, body, created_at) VALUES (?, ?, ?, ?, 'sla_breach', 'sla', ?, ?, ?)",
                    )
                    .bind(Uuid::now_v7().to_string())
                    .bind(recipient)
                    .bind(&t.id)
                    .bind(&t.key_text)
                    .bind(format!("SLA breached on {}", t.key_text))
                    .bind(format!("Policy '{}' exceeded target duration", pol.name))
                    .bind(&now_str)
                    .execute(pool)
                    .await;
                }
            }
        }
    }
    newly_breached
}

fn policy_matches_ticket(match_dql: &str, ticket: &TicketRow) -> bool {
    let trimmed = match_dql.trim();
    if trimmed.is_empty() {
        return true;
    }
    for term in trimmed.split_whitespace() {
        if let Some((k, v)) = term.split_once(':') {
            match k.to_ascii_lowercase().as_str() {
                "kind" | "type" if !v.split(',').any(|x| x.eq_ignore_ascii_case(&ticket.kind)) => {
                    return false;
                }
                "priority" | "prio"
                    if !v
                        .split(',')
                        .any(|x| x.eq_ignore_ascii_case(&ticket.priority)) =>
                {
                    return false;
                }
                _ => {}
            }
        }
    }
    true
}
