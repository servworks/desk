use std::{io::Read, path::PathBuf};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use reqwest::Method;
use serde_json::{Value, json};

use crate::client::http::ApiClient;

#[derive(Debug, Subcommand)]
pub enum TicketCommand {
    /// List or search tickets using DQL
    #[command(alias = "list")]
    Ls {
        #[arg(short = 'p', long)]
        project: Option<String>,
        #[arg(long)]
        mine: bool,
        #[arg(long)]
        include_archived: bool,
        #[arg(long)]
        limit: Option<i64>,
        #[arg(long)]
        offset: Option<i64>,
        query: Vec<String>,
    },
    /// Show ticket details
    #[command(aliases = ["get", "info", "view"])]
    Show { key: String },
    /// Create a new ticket
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        title: String,
        #[arg(long, default_value = "task")]
        kind: String,
        #[arg(long, default_value = "medium")]
        priority: String,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        assignee: Option<String>,
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        cycle: Option<String>,
        #[arg(long)]
        milestone: Option<String>,
        #[arg(long)]
        points: Option<f64>,
        #[arg(long)]
        start_date: Option<String>,
        #[arg(long)]
        due: Option<String>,
        #[arg(long)]
        estimate: Option<i64>,
        #[arg(long)]
        template: Option<String>,
        #[arg(long = "label")]
        labels: Vec<String>,
        #[arg(long = "component")]
        components: Vec<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        security_level: Option<String>,
        #[arg(long = "security-acl")]
        security_acl: Vec<String>,
        #[arg(long)]
        custom_fields_json: Option<String>,
    },
    /// Edit ticket fields
    #[command(aliases = ["set", "update"])]
    Edit {
        key: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        priority: Option<String>,
        #[arg(long)]
        assignee: Option<String>,
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        cycle: Option<String>,
        #[arg(long)]
        milestone: Option<String>,
        #[arg(long)]
        points: Option<f64>,
        #[arg(long)]
        start_date: Option<String>,
        #[arg(long)]
        due: Option<String>,
        #[arg(long)]
        resolution: Option<String>,
        #[arg(long)]
        archived: Option<bool>,
        #[arg(long = "label")]
        labels: Option<Vec<String>>,
        #[arg(long = "component")]
        components: Option<Vec<String>>,
        #[arg(long)]
        security_level: Option<String>,
        #[arg(long = "security-acl")]
        security_acl: Option<Vec<String>>,
        #[arg(long)]
        custom_fields_json: Option<String>,
    },
    /// Delete a ticket
    #[command(aliases = ["delete", "remove"])]
    Rm { key: String },
    /// Bulk update multiple tickets
    Bulk {
        #[arg(long = "ticket", required = true)]
        tickets: Vec<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        priority: Option<String>,
        #[arg(long)]
        assignee: Option<String>,
        #[arg(long)]
        cycle: Option<String>,
        #[arg(long)]
        milestone: Option<String>,
        #[arg(long = "add-label")]
        add_labels: Vec<String>,
    },
    /// Move a ticket to a workflow state
    Move {
        key: String,
        state: String,
        #[arg(long)]
        before: Option<String>,
        #[arg(long)]
        after: Option<String>,
        #[arg(long)]
        resolution: Option<String>,
    },
    /// Start working on a ticket (in-progress + assign @me + git/jj snippet)
    Start { key: String },
    /// Clone an existing ticket
    Clone {
        key: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        subtasks: bool,
        #[arg(long)]
        no_checklist: bool,
        #[arg(long)]
        no_labels: bool,
    },
    /// Move a ticket to another project (retains old-key redirect alias)
    #[command(name = "move-project")]
    MoveProject {
        key: String,
        target_project: String,
        #[arg(long)]
        target_state: Option<String>,
    },
    /// Fetch compact agent-ready context bundle for a ticket
    Context { key: String },
    /// List ticket activity log
    Activity { key: String },
    /// Manage project triage queue
    #[command(subcommand)]
    Triage(TriageCommand),
    /// Manage ticket comments and reactions
    #[command(subcommand)]
    Comment(CommentCommand),
    /// Manage ticket checklist items
    #[command(subcommand)]
    Checklist(ChecklistCommand),
    /// Manage typed ticket links
    #[command(subcommand)]
    Link(LinkCommand),
    /// Manage developer links (commits, PRs, patches, CI runs)
    #[command(name = "dev-link", subcommand)]
    DevLink(DevLinkCommand),
    /// Manage ticket watchers
    #[command(subcommand)]
    Watch(WatchCommand),
    /// Manage file attachments on tickets
    #[command(subcommand)]
    Attachment(AttachmentCommand),
    /// Manage worklogs / time tracking on tickets
    #[command(subcommand)]
    Worklog(WorklogCommand),
}

#[derive(Debug, Subcommand)]
pub enum TriageCommand {
    #[command(alias = "list")]
    Ls {
        project: String,
    },
    Accept {
        key: String,
        #[arg(long)]
        state: Option<String>,
    },
    Decline {
        key: String,
    },
    Duplicate {
        key: String,
        duplicate_of: String,
    },
    Snooze {
        key: String,
        #[arg(long)]
        until: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum CommentCommand {
    #[command(alias = "list")]
    Ls { key: String },
    #[command(aliases = ["create", "new"])]
    Add { key: String, text: String },
    #[command(aliases = ["set", "update"])]
    Edit {
        key: String,
        id: String,
        text: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { key: String, id: String },
    /// Toggle an emoji reaction on a comment
    React {
        key: String,
        id: String,
        emoji: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ChecklistCommand {
    #[command(alias = "list")]
    Ls { key: String },
    #[command(aliases = ["create", "new"])]
    Add { key: String, text: String },
    #[command(aliases = ["set", "update"])]
    Edit {
        key: String,
        id: String,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        done: Option<bool>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { key: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum LinkCommand {
    #[command(alias = "list")]
    Ls { key: String },
    #[command(aliases = ["create", "new"])]
    Add {
        key: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        blocks: Option<String>,
        #[arg(long)]
        relates: Option<String>,
        #[arg(long)]
        duplicates: Option<String>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { key: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum DevLinkCommand {
    #[command(alias = "list")]
    Ls { key: String },
    #[command(aliases = ["create", "new"])]
    Add {
        key: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        external_id: String,
        #[arg(long, default_value = "")]
        repo: String,
        #[arg(long, default_value = "")]
        title: String,
        #[arg(long = "link-url", value_name = "URL", default_value = "")]
        link_url: String,
        #[arg(long, default_value = "open")]
        status: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { key: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum WatchCommand {
    #[command(alias = "list")]
    Ls { key: String },
    #[command(aliases = ["create", "new"])]
    Add {
        key: String,
        #[arg(long)]
        user: Option<String>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm {
        key: String,
        #[arg(long, default_value = "@me")]
        user: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum AttachmentCommand {
    #[command(alias = "list")]
    Ls { key: String },
    #[command(aliases = ["add", "create"])]
    Upload { key: String, file: PathBuf },
    #[command(alias = "get")]
    Download {
        key: String,
        id: String,
        #[arg(short = 'o', long)]
        out: PathBuf,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { key: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum WorklogCommand {
    #[command(alias = "list")]
    Ls { key: String },
    #[command(aliases = ["create", "new"])]
    Add {
        key: String,
        duration: String,
        #[arg(long, default_value = "")]
        note: String,
    },
    #[command(aliases = ["set", "update"])]
    Edit {
        key: String,
        id: String,
        #[arg(long)]
        duration: Option<String>,
        #[arg(long)]
        note: Option<String>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { key: String, id: String },
}

pub fn parse_worklog_minutes(raw: &str) -> Result<i64> {
    if let Ok(mins) = raw.trim().parse::<i64>() {
        return Ok(mins);
    }
    let dur = humantime::parse_duration(raw.trim())?;
    Ok(dur.as_secs().div_ceil(60) as i64)
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: TicketCommand) -> Result<()> {
    match cmd {
        TicketCommand::Ls {
            project,
            mine,
            include_archived,
            limit,
            offset,
            query,
        } => {
            let mut dql = query.join(" ");
            if mine {
                if !dql.is_empty() {
                    dql.push(' ');
                }
                dql.push_str("assignee:@me status:open");
            }
            let limit_s = limit.map(|v| v.to_string());
            let offset_s = offset.map(|v| v.to_string());
            let mut params: Vec<(&str, &str)> = Vec::new();
            if let Some(ref p) = project {
                params.push(("project", p.as_str()));
            }
            if !dql.trim().is_empty() {
                params.push(("q", dql.as_str()));
            }
            if include_archived {
                params.push(("include_archived", "true"));
            }
            if let Some(ref l) = limit_s {
                params.push(("limit", l.as_str()));
            }
            if let Some(ref o) = offset_s {
                params.push(("offset", o.as_str()));
            }
            let val = api
                .api_json(Method::GET, &["tickets"], &params, None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["KEY", "STATE", "PRIORITY", "ASSIGNEE", "TITLE"]);
                if let Some(arr) = val.as_array() {
                    for row in arr {
                        t.row([
                            row["key_text"].as_str().unwrap_or("-"),
                            row["state_name"].as_str().unwrap_or("-"),
                            row["priority"].as_str().unwrap_or("-"),
                            row["assignee"].as_str().unwrap_or("-"),
                            row["title"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        TicketCommand::Show { key } => {
            let val = api
                .api_json(Method::GET, &["tickets", &key], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let t = &val["ticket"];
                print_kv(
                    &[
                        ("Key", t["key_text"].as_str().unwrap_or(&key).to_owned()),
                        ("Title", t["title"].as_str().unwrap_or("-").to_owned()),
                        ("State", t["state_name"].as_str().unwrap_or("-").to_owned()),
                        ("Priority", t["priority"].as_str().unwrap_or("-").to_owned()),
                        ("Kind", t["kind"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Assignee",
                            t["assignee"].as_str().unwrap_or("unassigned").to_owned(),
                        ),
                        ("Reporter", t["reporter"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
                let desc = t["description_md"].as_str().unwrap_or("");
                if !desc.trim().is_empty() {
                    println!("\n{desc}");
                }
            })
        }
        TicketCommand::Create {
            project,
            title,
            kind,
            priority,
            state,
            assignee,
            parent,
            cycle,
            milestone,
            points,
            start_date,
            due,
            estimate,
            template,
            labels,
            components,
            body,
            security_level,
            security_acl,
            custom_fields_json,
        } => {
            let description_md = match body.as_deref() {
                Some("-") => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s)?;
                    s
                }
                Some(s) => s.to_owned(),
                None => String::new(),
            };
            let custom_fields: Value = match custom_fields_json {
                Some(raw) => serde_json::from_str(&raw).context("parsing --custom-fields-json")?,
                None => json!({}),
            };
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets"],
                    &[],
                    Some(json!({
                        "project": project,
                        "title": title,
                        "description_md": description_md,
                        "kind": kind,
                        "priority": priority,
                        "state": state,
                        "assignee": assignee,
                        "parent": parent,
                        "cycle_id": cycle,
                        "milestone_id": milestone,
                        "estimate_points": points,
                        "start_date": start_date,
                        "due_at": due,
                        "original_estimate_minutes": estimate,
                        "template_id": template,
                        "labels": labels,
                        "components": components,
                        "security_level": security_level,
                        "security_acl": security_acl,
                        "custom_fields": custom_fields,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Key", val["key_text"].as_str().unwrap_or("-").to_owned()),
                        ("Title", val["title"].as_str().unwrap_or("-").to_owned()),
                        (
                            "State",
                            val["state_name"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        TicketCommand::Edit {
            key,
            title,
            body,
            kind,
            state,
            priority,
            assignee,
            parent,
            cycle,
            milestone,
            points,
            start_date,
            due,
            resolution,
            archived,
            labels,
            components,
            security_level,
            security_acl,
            custom_fields_json,
        } => {
            let mut patch = serde_json::Map::new();
            if let Some(v) = title {
                patch.insert("title".into(), json!(v));
            }
            if let Some(v) = body {
                patch.insert("description_md".into(), json!(v));
            }
            if let Some(v) = kind {
                patch.insert("kind".into(), json!(v));
            }
            if let Some(v) = state {
                patch.insert("state".into(), json!(v));
            }
            if let Some(v) = priority {
                patch.insert("priority".into(), json!(v));
            }
            if let Some(v) = assignee {
                patch.insert(
                    "assignee".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = parent {
                patch.insert(
                    "parent".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = cycle {
                patch.insert(
                    "cycle_id".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = milestone {
                patch.insert(
                    "milestone_id".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = points {
                patch.insert("estimate_points".into(), json!(v));
            }
            if let Some(v) = start_date {
                patch.insert(
                    "start_date".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = due {
                patch.insert(
                    "due_at".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = resolution {
                patch.insert(
                    "resolution".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = archived {
                patch.insert("archived".into(), json!(v));
            }
            if let Some(v) = labels {
                patch.insert("labels".into(), json!(v));
            }
            if let Some(v) = components {
                patch.insert("components".into(), json!(v));
            }
            if let Some(v) = security_level {
                patch.insert("security_level".into(), json!(v));
            }
            if let Some(v) = security_acl {
                patch.insert("security_acl".into(), json!(v));
            }
            if let Some(raw) = custom_fields_json {
                let parsed: Value =
                    serde_json::from_str(&raw).context("parsing --custom-fields-json")?;
                patch.insert("custom_fields".into(), parsed);
            }
            let val = api
                .api_json(
                    Method::PATCH,
                    &["tickets", &key],
                    &[],
                    Some(Value::Object(patch)),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Key", val["key_text"].as_str().unwrap_or(&key).to_owned()),
                        (
                            "State",
                            val["state_name"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "Priority",
                            val["priority"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        TicketCommand::Rm { key } => {
            let val = api
                .api_json(Method::DELETE, &["tickets", &key], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[(
                        "Deleted",
                        val["deleted"].as_str().unwrap_or(&key).to_owned(),
                    )],
                    fmt,
                );
            })
        }
        TicketCommand::Bulk {
            tickets,
            state,
            priority,
            assignee,
            cycle,
            milestone,
            add_labels,
        } => {
            let mut body = serde_json::Map::new();
            body.insert("tickets".into(), json!(tickets));
            if let Some(v) = state {
                body.insert("state".into(), json!(v));
            }
            if let Some(v) = priority {
                body.insert("priority".into(), json!(v));
            }
            if let Some(v) = assignee {
                body.insert(
                    "assignee".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = cycle {
                body.insert(
                    "cycle_id".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = milestone {
                body.insert(
                    "milestone_id".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if !add_labels.is_empty() {
                body.insert("add_labels".into(), json!(add_labels));
            }
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", "bulk"],
                    &[],
                    Some(Value::Object(body)),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                let updated = val["updated"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                print_kv(&[("Updated", updated)], fmt);
            })
        }
        TicketCommand::Move {
            key,
            state,
            before,
            after,
            resolution,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "move"],
                    &[],
                    Some(json!({
                        "state": state,
                        "before_ticket": before,
                        "after_ticket": after,
                        "resolution": resolution,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Key", val["key_text"].as_str().unwrap_or(&key).to_owned()),
                        (
                            "State",
                            val["state_name"].as_str().unwrap_or(&state).to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        TicketCommand::Start { key } => {
            let me = api
                .api_json(Method::GET, &["auth", "whoami"], &[], None)
                .await?;
            let sub = me["sub"].as_str().unwrap_or("dev").to_owned();
            let _ = api
                .api_json(
                    Method::PATCH,
                    &["tickets", &key],
                    &[],
                    Some(json!({ "state": "in-progress", "assignee": sub })),
                )
                .await?;
            let ctx = api
                .api_json(Method::GET, &["tickets", &key, "context"], &[], None)
                .await?;
            emit_output(global, &ctx, |fmt| {
                print_kv(
                    &[
                        ("Ticket", key.clone()),
                        (
                            "Git",
                            ctx["git_checkout_cmd"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("JJ", ctx["jj_new_cmd"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        TicketCommand::Clone {
            key,
            title,
            subtasks,
            no_checklist,
            no_labels,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "clone"],
                    &[],
                    Some(json!({
                        "title": title,
                        "include_subtasks": subtasks,
                        "include_checklist": !no_checklist,
                        "include_labels": !no_labels,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Cloned", val["key_text"].as_str().unwrap_or("-").to_owned()),
                        ("Title", val["title"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        TicketCommand::MoveProject {
            key,
            target_project,
            target_state,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "move-project"],
                    &[],
                    Some(json!({
                        "target_project": target_project,
                        "target_state": target_state,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Old key", key),
                        (
                            "New key",
                            val["key_text"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        TicketCommand::Context { key } => {
            let val = api
                .api_json(Method::GET, &["tickets", &key, "context"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Key", val["key"].as_str().unwrap_or(&key).to_owned()),
                        (
                            "Branch",
                            val["git_branch_suggestion"]
                                .as_str()
                                .unwrap_or("-")
                                .to_owned(),
                        ),
                        (
                            "Git",
                            val["git_checkout_cmd"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("JJ", val["jj_new_cmd"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        TicketCommand::Activity { key } => {
            let val = api
                .api_json(Method::GET, &["tickets", &key, "activity"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["CREATED_AT", "ACTOR", "ACTION", "DETAIL"]);
                if let Some(arr) = val.as_array() {
                    for a in arr {
                        t.row([
                            a["created_at"].as_str().unwrap_or("-"),
                            a["actor"].as_str().unwrap_or("-"),
                            a["action"].as_str().unwrap_or("-"),
                            a["detail_json"].as_str().unwrap_or("{}"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        TicketCommand::Triage(sub) => run_triage(api, global, sub).await,
        TicketCommand::Comment(sub) => run_comment(api, global, sub).await,
        TicketCommand::Checklist(sub) => run_checklist(api, global, sub).await,
        TicketCommand::Link(sub) => run_link(api, global, sub).await,
        TicketCommand::DevLink(sub) => run_dev_link(api, global, sub).await,
        TicketCommand::Watch(sub) => run_watch(api, global, sub).await,
        TicketCommand::Attachment(sub) => run_attachment(api, global, sub).await,
        TicketCommand::Worklog(sub) => run_worklog(api, global, sub).await,
    }
}

async fn run_triage(api: &ApiClient, global: &GlobalArgs, cmd: TriageCommand) -> Result<()> {
    match cmd {
        TriageCommand::Ls { project } => {
            let val = api
                .api_json(Method::GET, &["projects", &project, "triage"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["KEY", "PRIORITY", "REPORTER", "TITLE"]);
                if let Some(arr) = val.as_array() {
                    for row in arr {
                        t.row([
                            row["key_text"].as_str().unwrap_or("-"),
                            row["priority"].as_str().unwrap_or("-"),
                            row["reporter"].as_str().unwrap_or("-"),
                            row["title"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        TriageCommand::Accept { key, state } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "triage", "accept"],
                    &[],
                    Some(json!({ "target_state": state })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Key", val["key_text"].as_str().unwrap_or(&key).to_owned()),
                        (
                            "State",
                            val["state_name"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        TriageCommand::Decline { key } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "triage", "decline"],
                    &[],
                    Some(json!({})),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Key", val["key_text"].as_str().unwrap_or(&key).to_owned()),
                        (
                            "State",
                            val["state_name"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        TriageCommand::Duplicate { key, duplicate_of } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "triage", "duplicate"],
                    &[],
                    Some(json!({ "duplicate_of": duplicate_of })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Key", val["key_text"].as_str().unwrap_or(&key).to_owned()),
                        ("Duplicate of", duplicate_of),
                    ],
                    fmt,
                );
            })
        }
        TriageCommand::Snooze { key, until } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "triage", "snooze"],
                    &[],
                    Some(json!({ "snoozed_until": until })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Key", val["key_text"].as_str().unwrap_or(&key).to_owned()),
                        (
                            "Snoozed until",
                            val["snoozed_until"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
    }
}

async fn run_comment(api: &ApiClient, global: &GlobalArgs, cmd: CommentCommand) -> Result<()> {
    match cmd {
        CommentCommand::Ls { key } => {
            let val = api
                .api_json(Method::GET, &["tickets", &key, "comments"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "AUTHOR", "CREATED_AT", "BODY"]);
                if let Some(arr) = val.as_array() {
                    for c in arr {
                        t.row([
                            c["id"].as_str().unwrap_or("-"),
                            c["author"].as_str().unwrap_or("-"),
                            c["created_at"].as_str().unwrap_or("-"),
                            c["body_md"].as_str().unwrap_or(""),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        CommentCommand::Add { key, text } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "comments"],
                    &[],
                    Some(json!({ "body_md": text })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Ticket", key),
                    ],
                    fmt,
                );
            })
        }
        CommentCommand::Edit { key, id, text } => {
            let val = api
                .api_json(
                    Method::PATCH,
                    &["tickets", &key, "comments", &id],
                    &[],
                    Some(json!({ "body_md": text })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Updated comment", id)], fmt);
            })
        }
        CommentCommand::Rm { key, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["tickets", &key, "comments", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted comment", id)], fmt);
            })
        }
        CommentCommand::React { key, id, emoji } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "comments", &id, "reactions"],
                    &[],
                    Some(json!({ "emoji": emoji })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Comment", id),
                        ("Emoji", emoji),
                        ("Active", val["active"].to_string()),
                    ],
                    fmt,
                );
            })
        }
    }
}

async fn run_checklist(api: &ApiClient, global: &GlobalArgs, cmd: ChecklistCommand) -> Result<()> {
    match cmd {
        ChecklistCommand::Ls { key } => {
            let val = api
                .api_json(Method::GET, &["tickets", &key, "checklist"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "DONE", "TEXT"]);
                if let Some(arr) = val.as_array() {
                    for item in arr {
                        t.row([
                            item["id"].as_str().unwrap_or("-"),
                            if item["done"].as_i64().unwrap_or(0) != 0 {
                                "yes"
                            } else {
                                "no"
                            },
                            item["text"].as_str().unwrap_or(""),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ChecklistCommand::Add { key, text } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "checklist"],
                    &[],
                    Some(json!({ "text": text })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Text", val["text"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        ChecklistCommand::Edit {
            key,
            id,
            text,
            done,
        } => {
            let val = api
                .api_json(
                    Method::PATCH,
                    &["tickets", &key, "checklist", &id],
                    &[],
                    Some(json!({ "text": text, "done": done })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or(&id).to_owned()),
                        ("Done", (val["done"].as_i64().unwrap_or(0) != 0).to_string()),
                    ],
                    fmt,
                );
            })
        }
        ChecklistCommand::Rm { key, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["tickets", &key, "checklist", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted checklist item", id)], fmt);
            })
        }
    }
}

async fn run_link(api: &ApiClient, global: &GlobalArgs, cmd: LinkCommand) -> Result<()> {
    match cmd {
        LinkCommand::Ls { key } => {
            let val = api
                .api_json(Method::GET, &["tickets", &key, "links"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "KIND", "DIRECTION", "PEER", "TITLE"]);
                if let Some(arr) = val.as_array() {
                    for l in arr {
                        t.row([
                            l["id"].as_str().unwrap_or("-"),
                            l["kind"].as_str().unwrap_or("-"),
                            l["direction"].as_str().unwrap_or("-"),
                            l["peer_key"].as_str().unwrap_or("-"),
                            l["peer_title"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        LinkCommand::Add {
            key,
            kind,
            target,
            blocks,
            relates,
            duplicates,
        } => {
            let (resolved_kind, resolved_target) = if let Some(t) = blocks {
                ("blocks".to_owned(), t)
            } else if let Some(t) = relates {
                ("relates_to".to_owned(), t)
            } else if let Some(t) = duplicates {
                ("duplicates".to_owned(), t)
            } else if let (Some(k), Some(t)) = (kind, target) {
                (k, t)
            } else {
                bail!("specify --kind + --target, or one of --blocks, --relates, --duplicates");
            };
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "links"],
                    &[],
                    Some(json!({ "target": resolved_target, "kind": resolved_kind })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Source", key),
                        ("Kind", resolved_kind),
                        ("Target", resolved_target),
                    ],
                    fmt,
                );
            })
        }
        LinkCommand::Rm { key, id } => {
            let val = api
                .api_json(Method::DELETE, &["tickets", &key, "links", &id], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted link", id)], fmt);
            })
        }
    }
}

async fn run_dev_link(api: &ApiClient, global: &GlobalArgs, cmd: DevLinkCommand) -> Result<()> {
    match cmd {
        DevLinkCommand::Ls { key } => {
            let val = api
                .api_json(Method::GET, &["tickets", &key, "dev-links"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "PROVIDER", "KIND", "STATUS", "TITLE", "URL"]);
                if let Some(arr) = val.as_array() {
                    for d in arr {
                        t.row([
                            d["id"].as_str().unwrap_or("-"),
                            d["provider"].as_str().unwrap_or("-"),
                            d["kind"].as_str().unwrap_or("-"),
                            d["status"].as_str().unwrap_or("-"),
                            d["title"].as_str().unwrap_or("-"),
                            d["url"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        DevLinkCommand::Add {
            key,
            provider,
            kind,
            external_id,
            repo,
            title,
            link_url,
            status,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "dev-links"],
                    &[],
                    Some(json!({
                        "provider": provider,
                        "kind": kind,
                        "external_id": external_id,
                        "repo": repo,
                        "title": title,
                        "url": link_url,
                        "status": status,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Provider", provider),
                        ("External ID", external_id),
                    ],
                    fmt,
                );
            })
        }
        DevLinkCommand::Rm { key, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["tickets", &key, "dev-links", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted dev-link", id)], fmt);
            })
        }
    }
}

async fn run_watch(api: &ApiClient, global: &GlobalArgs, cmd: WatchCommand) -> Result<()> {
    match cmd {
        WatchCommand::Ls { key } => {
            let val = api
                .api_json(Method::GET, &["tickets", &key, "watchers"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["WATCHER"]);
                if let Some(arr) = val.as_array() {
                    for w in arr {
                        t.row([w.as_str().unwrap_or("-")]);
                    }
                }
                t.print(fmt);
            })
        }
        WatchCommand::Add { key, user } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "watchers"],
                    &[],
                    Some(json!({ "user": user })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Ticket", key),
                        (
                            "Watching",
                            val["watching"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        WatchCommand::Rm { key, user } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["tickets", &key, "watchers", &user],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Ticket", key),
                        (
                            "Unwatched",
                            val["unwatched"].as_str().unwrap_or(&user).to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
    }
}

async fn run_attachment(
    api: &ApiClient,
    global: &GlobalArgs,
    cmd: AttachmentCommand,
) -> Result<()> {
    match cmd {
        AttachmentCommand::Ls { key } => {
            let val = api
                .api_json(Method::GET, &["tickets", &key, "attachments"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "FILENAME", "SIZE", "UPLOADED_BY", "CREATED_AT"]);
                if let Some(arr) = val.as_array() {
                    for a in arr {
                        t.row([
                            a["id"].as_str().unwrap_or("-"),
                            a["filename"].as_str().unwrap_or("-"),
                            &a["size_bytes"].to_string(),
                            a["uploaded_by"].as_str().unwrap_or("-"),
                            a["created_at"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        AttachmentCommand::Upload { key, file } => {
            let bytes = std::fs::read(&file)
                .with_context(|| format!("reading attachment {}", file.display()))?;
            let name = file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("attachment.bin");
            let val = api
                .api_upload_file(&["tickets", &key, "attachments"], name, bytes)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Filename",
                            val["filename"].as_str().unwrap_or(name).to_owned(),
                        ),
                        ("Bytes", val["size_bytes"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        AttachmentCommand::Download { key, id, out } => {
            let bytes = api
                .api_bytes(&["tickets", &key, "attachments", &id], &[])
                .await?;
            std::fs::write(&out, &bytes)
                .with_context(|| format!("writing attachment to {}", out.display()))?;
            let meta = json!({
                "id": id,
                "path": out.display().to_string(),
                "bytes": bytes.len(),
            });
            emit_output(global, &meta, |fmt| {
                print_kv(
                    &[
                        ("ID", id),
                        ("Path", out.display().to_string()),
                        ("Bytes", bytes.len().to_string()),
                    ],
                    fmt,
                );
            })
        }
        AttachmentCommand::Rm { key, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["tickets", &key, "attachments", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted attachment", id)], fmt);
            })
        }
    }
}

async fn run_worklog(api: &ApiClient, global: &GlobalArgs, cmd: WorklogCommand) -> Result<()> {
    match cmd {
        WorklogCommand::Ls { key } => {
            let val = api
                .api_json(Method::GET, &["tickets", &key, "worklogs"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "AUTHOR", "MINUTES", "LOGGED_AT", "NOTE"]);
                if let Some(arr) = val.as_array() {
                    for w in arr {
                        t.row([
                            w["id"].as_str().unwrap_or("-"),
                            w["author"].as_str().unwrap_or("-"),
                            &w["minutes"].to_string(),
                            w["logged_at"].as_str().unwrap_or("-"),
                            w["note"].as_str().unwrap_or(""),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        WorklogCommand::Add {
            key,
            duration,
            note,
        } => {
            let minutes = parse_worklog_minutes(&duration)?;
            let val = api
                .api_json(
                    Method::POST,
                    &["tickets", &key, "worklogs"],
                    &[],
                    Some(json!({ "minutes": minutes, "note": note })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Ticket", key),
                        ("Minutes", minutes.to_string()),
                    ],
                    fmt,
                );
            })
        }
        WorklogCommand::Edit {
            key,
            id,
            duration,
            note,
        } => {
            let minutes = duration.as_deref().map(parse_worklog_minutes).transpose()?;
            let val = api
                .api_json(
                    Method::PATCH,
                    &["tickets", &key, "worklogs", &id],
                    &[],
                    Some(json!({ "minutes": minutes, "note": note })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or(&id).to_owned()),
                        ("Minutes", val["minutes"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        WorklogCommand::Rm { key, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["tickets", &key, "worklogs", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted worklog", id)], fmt);
            })
        }
    }
}
