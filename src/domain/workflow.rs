use std::collections::BTreeSet;

use anyhow::{Result, bail, ensure};
use sqlx::SqlitePool;

pub const VALID_CATEGORIES: &[&str] = &[
    "triage",
    "backlog",
    "unstarted",
    "started",
    "completed",
    "canceled",
];

pub const VALID_KINDS: &[&str] = &["plan", "epic", "story", "task", "bug", "chore", "incident"];

pub const VALID_PRIORITIES: &[&str] = &["urgent", "high", "medium", "low", "none"];

pub const VALID_LINK_KINDS: &[&str] = &["blocks", "relates_to", "duplicates", "discovered_from"];

pub const VALID_ARTIFACT_KINDS: &[&str] = &[
    "plan_spec",
    "walkthrough",
    "screenshot",
    "log",
    "diff",
    "test_report",
    "attachment",
];

pub const VALID_CHECK_KINDS: &[&str] =
    &["command", "cast_ci", "artifact_present", "manual_approval"];

pub const VALID_CHECK_STATUSES: &[&str] = &["pending", "running", "pass", "fail", "skipped"];

pub const VALID_FIELD_TYPES: &[&str] = &[
    "text",
    "number",
    "select",
    "multi_select",
    "date",
    "bool",
    "user",
    "url",
];

pub struct DefaultStateSeed {
    pub name: &'static str,
    pub slug: &'static str,
    pub category: &'static str,
    pub color: &'static str,
    pub position: i64,
    pub is_default: bool,
}

pub const DEFAULT_WORKFLOW_STATES: &[DefaultStateSeed] = &[
    DefaultStateSeed {
        name: "Triage",
        slug: "triage",
        category: "triage",
        color: "#a855f7",
        position: 0,
        is_default: false,
    },
    DefaultStateSeed {
        name: "Backlog",
        slug: "backlog",
        category: "backlog",
        color: "#64748b",
        position: 1,
        is_default: false,
    },
    DefaultStateSeed {
        name: "Todo",
        slug: "todo",
        category: "unstarted",
        color: "#3b82f6",
        position: 2,
        is_default: true,
    },
    DefaultStateSeed {
        name: "In Progress",
        slug: "in-progress",
        category: "started",
        color: "#f59e0b",
        position: 3,
        is_default: false,
    },
    DefaultStateSeed {
        name: "In Review",
        slug: "in-review",
        category: "started",
        color: "#06b6d4",
        position: 4,
        is_default: false,
    },
    DefaultStateSeed {
        name: "Done",
        slug: "done",
        category: "completed",
        color: "#22c55e",
        position: 5,
        is_default: false,
    },
    DefaultStateSeed {
        name: "Canceled",
        slug: "canceled",
        category: "canceled",
        color: "#ef4444",
        position: 6,
        is_default: false,
    },
];

pub fn normalize_project_key(raw: &str) -> Result<String> {
    let key = raw.trim().to_ascii_uppercase();
    ensure!(
        (2..=10).contains(&key.len()),
        "project key must be 2-10 ASCII letters/digits"
    );
    ensure!(
        key.as_bytes()[0].is_ascii_uppercase()
            && key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()),
        "project key must start with A-Z and contain only A-Z or 0-9"
    );
    Ok(key)
}

pub fn slugify(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_end_matches('-').to_owned()
}

pub fn validate_kind(kind: &str) -> Result<String> {
    let k = kind.trim().to_ascii_lowercase();
    ensure!(
        VALID_KINDS.contains(&k.as_str()),
        "invalid ticket kind {k:?}"
    );
    Ok(k)
}

pub fn validate_priority(priority: &str) -> Result<String> {
    let p = priority.trim().to_ascii_lowercase();
    ensure!(
        VALID_PRIORITIES.contains(&p.as_str()),
        "invalid ticket priority {p:?}"
    );
    Ok(p)
}

pub fn validate_category(cat: &str) -> Result<String> {
    let c = cat.trim().to_ascii_lowercase();
    ensure!(
        VALID_CATEGORIES.contains(&c.as_str()),
        "invalid workflow state category {c:?}"
    );
    Ok(c)
}

pub fn validate_link_kind(kind: &str) -> Result<String> {
    let k = kind.trim().to_ascii_lowercase();
    ensure!(
        VALID_LINK_KINDS.contains(&k.as_str()),
        "invalid link kind {k:?}"
    );
    Ok(k)
}

pub fn validate_field_type(ft: &str) -> Result<String> {
    let f = ft.trim().to_ascii_lowercase();
    ensure!(
        VALID_FIELD_TYPES.contains(&f.as_str()),
        "invalid custom field type {f:?}"
    );
    Ok(f)
}

pub fn validate_artifact_kind(kind: &str) -> Result<String> {
    let k = kind.trim().to_ascii_lowercase();
    ensure!(
        VALID_ARTIFACT_KINDS.contains(&k.as_str()),
        "invalid artifact kind {k:?}"
    );
    Ok(k)
}

pub fn artifact_kind_auto_pinned(kind: &str) -> bool {
    matches!(kind, "plan_spec" | "walkthrough")
}

pub fn validate_check_kind(kind: &str) -> Result<String> {
    let k = kind.trim().to_ascii_lowercase();
    ensure!(
        VALID_CHECK_KINDS.contains(&k.as_str()),
        "invalid check kind {k:?}"
    );
    Ok(k)
}

pub fn validate_check_status(status: &str) -> Result<String> {
    let s = status.trim().to_ascii_lowercase();
    ensure!(
        VALID_CHECK_STATUSES.contains(&s.as_str()),
        "invalid check status {s:?}"
    );
    Ok(s)
}

/// Checks that assigning `new_parent_id` as parent of `ticket_id` creates no cycle.
pub async fn check_no_parent_cycle(
    pool: &SqlitePool,
    ticket_id: &str,
    new_parent_id: &str,
) -> Result<()> {
    if ticket_id == new_parent_id {
        bail!("ticket cannot be its own parent");
    }
    let mut current = Some(new_parent_id.to_owned());
    let mut visited = BTreeSet::new();
    while let Some(id) = current {
        if id == ticket_id {
            bail!("parent assignment would create a hierarchy cycle");
        }
        if !visited.insert(id.clone()) {
            break;
        }
        current =
            sqlx::query_scalar::<_, Option<String>>("SELECT parent_id FROM tickets WHERE id = ?")
                .bind(&id)
                .fetch_optional(pool)
                .await?
                .flatten();
    }
    Ok(())
}

/// Checks that adding a `blocks` edge `source -> target` creates no cycle.
pub async fn check_no_blocks_cycle(
    pool: &SqlitePool,
    source_id: &str,
    target_id: &str,
) -> Result<()> {
    if source_id == target_id {
        bail!("ticket cannot block itself");
    }
    let mut stack = vec![target_id.to_owned()];
    let mut visited = BTreeSet::new();
    while let Some(node) = stack.pop() {
        if node == source_id {
            bail!("blocks link would create a dependency cycle");
        }
        if !visited.insert(node.clone()) {
            continue;
        }
        let nexts: Vec<String> = sqlx::query_scalar(
            "SELECT target_ticket_id FROM ticket_links WHERE source_ticket_id = ? AND kind = 'blocks'",
        )
        .bind(&node)
        .fetch_all(pool)
        .await?;
        stack.extend(nexts);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketMention {
    pub key: String,
    pub closes: bool,
}

/// Extracts `KEY-123` ticket references and whether preceded by a closing keyword (`Fixes`, `Closes`, `Resolves`).
pub fn extract_ticket_refs(text: &str) -> Vec<TicketMention> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    let tokens: Vec<&str> = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|s| !s.is_empty())
        .collect();

    for (idx, tok) in tokens.iter().enumerate() {
        let Some((prefix, num)) = tok.split_once('-') else {
            continue;
        };
        if !(2..=10).contains(&prefix.len())
            || num.is_empty()
            || !prefix.as_bytes()[0].is_ascii_alphabetic()
            || !prefix.bytes().all(|b| b.is_ascii_alphanumeric())
            || !num.bytes().all(|b| b.is_ascii_digit())
        {
            continue;
        }
        let key = format!("{}-{num}", prefix.to_ascii_uppercase());
        let closes = idx > 0
            && matches!(
                tokens[idx - 1].to_ascii_lowercase().as_str(),
                "fix"
                    | "fixes"
                    | "fixed"
                    | "close"
                    | "closes"
                    | "closed"
                    | "resolve"
                    | "resolves"
                    | "resolved"
            );
        if seen.insert(key.clone()) {
            out.push(TicketMention { key, closes });
        } else if closes && let Some(existing) = out.iter_mut().find(|m| m.key == key) {
            existing.closes = true;
        }
    }
    out
}

/// Extracts unique `@username` mentions from Markdown text.
pub fn extract_user_mentions(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for word in text.split_whitespace() {
        let trimmed = word.trim_matches(|c: char| {
            !c.is_ascii_alphanumeric() && c != '@' && c != '-' && c != '_' && c != '.'
        });
        if let Some(user) = trimmed.strip_prefix('@')
            && !user.is_empty()
            && user.len() <= 64
            && user.as_bytes()[0].is_ascii_alphanumeric()
        {
            seen.insert(user.to_owned());
        }
    }
    seen.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_closing_and_plain_ticket_refs() {
        let refs =
            extract_ticket_refs("Fixes hive-42 and relates to DESK-7 (also closes veco-100)");
        assert_eq!(
            refs,
            vec![
                TicketMention {
                    key: "HIVE-42".into(),
                    closes: true
                },
                TicketMention {
                    key: "DESK-7".into(),
                    closes: false
                },
                TicketMention {
                    key: "VECO-100".into(),
                    closes: true
                },
            ]
        );
    }
}
