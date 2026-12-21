use anyhow::Result;
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use reqwest::Method;
use serde_json::{Value, json};

use crate::client::http::ApiClient;

#[derive(Debug, Subcommand)]
pub enum PlanCommand {
    /// Manage cycles / sprints
    #[command(subcommand)]
    Cycle(CycleCommand),
    /// Manage milestones & release changelogs
    #[command(subcommand)]
    Milestone(MilestoneCommand),
}

#[derive(Debug, Subcommand)]
pub enum CycleCommand {
    /// List cycles for a project
    #[command(alias = "list")]
    Ls { project: String },
    /// Create a cycle
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        name: String,
        #[arg(long)]
        starts: String,
        #[arg(long)]
        ends: String,
        #[arg(long, default_value = "upcoming")]
        status: String,
        #[arg(long, default_value = "")]
        goal: String,
        #[arg(long)]
        no_auto_rollover: bool,
    },
    /// Edit a cycle
    #[command(aliases = ["set", "update"])]
    Edit {
        project: String,
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        goal: Option<String>,
        #[arg(long)]
        starts: Option<String>,
        #[arg(long)]
        ends: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        auto_rollover: Option<bool>,
    },
    /// Close a cycle and roll unfinished tickets forward
    Rollover {
        project: String,
        id: String,
        #[arg(long)]
        target: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum MilestoneCommand {
    /// List milestones for a project
    #[command(alias = "list")]
    Ls { project: String },
    /// Create a milestone (optionally linked to a Bank release)
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        start_date: Option<String>,
        #[arg(long)]
        target_date: Option<String>,
        #[arg(long, default_value = "planned")]
        status: String,
        #[arg(long)]
        bank_cache: Option<String>,
        #[arg(long)]
        bank_repo: Option<String>,
        #[arg(long)]
        bank_version: Option<String>,
    },
    /// Edit a milestone
    #[command(aliases = ["set", "update"])]
    Edit {
        project: String,
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        start_date: Option<String>,
        #[arg(long)]
        target_date: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        bank_cache: Option<String>,
        #[arg(long)]
        bank_repo: Option<String>,
        #[arg(long)]
        bank_version: Option<String>,
    },
    /// Delete a milestone
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, id: String },
    /// Generate Markdown changelog for a milestone
    Changelog { project: String, milestone: String },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: PlanCommand) -> Result<()> {
    match cmd {
        PlanCommand::Cycle(c) => run_cycle(api, global, c).await,
        PlanCommand::Milestone(m) => run_milestone(api, global, m).await,
    }
}

async fn run_cycle(api: &ApiClient, global: &GlobalArgs, cmd: CycleCommand) -> Result<()> {
    match cmd {
        CycleCommand::Ls { project } => {
            let val = api
                .api_json(Method::GET, &["projects", &project, "cycles"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "STATUS", "STARTS", "ENDS", "DONE/TOTAL"]);
                if let Some(arr) = val.as_array() {
                    for entry in arr {
                        let c = &entry["cycle"];
                        let progress = format!("{}/{}", entry["done_count"], entry["total_count"]);
                        t.row([
                            c["id"].as_str().unwrap_or("-"),
                            c["name"].as_str().unwrap_or("-"),
                            c["status"].as_str().unwrap_or("-"),
                            c["starts_at"].as_str().unwrap_or("-"),
                            c["ends_at"].as_str().unwrap_or("-"),
                            &progress,
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        CycleCommand::Create {
            project,
            name,
            starts,
            ends,
            status,
            goal,
            no_auto_rollover,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "cycles"],
                    &[],
                    Some(json!({
                        "name": name,
                        "starts_at": starts,
                        "ends_at": ends,
                        "status": status,
                        "goal": goal,
                        "auto_rollover": !no_auto_rollover,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Status", val["status"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        CycleCommand::Edit {
            project,
            id,
            name,
            goal,
            starts,
            ends,
            status,
            auto_rollover,
        } => {
            let mut body = serde_json::Map::new();
            if let Some(v) = name {
                body.insert("name".into(), json!(v));
            }
            if let Some(v) = goal {
                body.insert("goal".into(), json!(v));
            }
            if let Some(v) = starts {
                body.insert("starts_at".into(), json!(v));
            }
            if let Some(v) = ends {
                body.insert("ends_at".into(), json!(v));
            }
            if let Some(v) = status {
                body.insert("status".into(), json!(v));
            }
            if let Some(v) = auto_rollover {
                body.insert("auto_rollover".into(), json!(v));
            }
            let val = api
                .api_json(
                    Method::PATCH,
                    &["projects", &project, "cycles", &id],
                    &[],
                    Some(Value::Object(body)),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or(&id).to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Status", val["status"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        CycleCommand::Rollover {
            project,
            id,
            target,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "cycles", &id, "rollover"],
                    &[],
                    Some(json!({ "target_cycle_id": target })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Cycle", val["cycle_id"].as_str().unwrap_or(&id).to_owned()),
                        ("Completed", val["completed_count"].to_string()),
                        ("Moved", val["moved_tickets"].to_string()),
                    ],
                    fmt,
                );
            })
        }
    }
}

async fn run_milestone(api: &ApiClient, global: &GlobalArgs, cmd: MilestoneCommand) -> Result<()> {
    match cmd {
        MilestoneCommand::Ls { project } => {
            let val = api
                .api_json(
                    Method::GET,
                    &["projects", &project, "milestones"],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "STATUS", "TARGET", "DONE/TOTAL", "BANK"]);
                if let Some(arr) = val.as_array() {
                    for entry in arr {
                        let m = &entry["milestone"];
                        let progress =
                            format!("{}/{}", entry["done_tickets"], entry["total_tickets"]);
                        t.row([
                            m["id"].as_str().unwrap_or("-"),
                            m["name"].as_str().unwrap_or("-"),
                            m["status"].as_str().unwrap_or("-"),
                            m["target_date"].as_str().unwrap_or("-"),
                            &progress,
                            m["bank_version"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        MilestoneCommand::Create {
            project,
            name,
            description,
            start_date,
            target_date,
            status,
            bank_cache,
            bank_repo,
            bank_version,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "milestones"],
                    &[],
                    Some(json!({
                        "name": name,
                        "description": description,
                        "start_date": start_date,
                        "target_date": target_date,
                        "status": status,
                        "bank_cache": bank_cache,
                        "bank_repo": bank_repo,
                        "bank_version": bank_version,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Status", val["status"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        MilestoneCommand::Edit {
            project,
            id,
            name,
            description,
            start_date,
            target_date,
            status,
            bank_cache,
            bank_repo,
            bank_version,
        } => {
            let mut body = serde_json::Map::new();
            if let Some(v) = name {
                body.insert("name".into(), json!(v));
            }
            if let Some(v) = description {
                body.insert("description".into(), json!(v));
            }
            if let Some(v) = start_date {
                body.insert(
                    "start_date".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = target_date {
                body.insert(
                    "target_date".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = status {
                body.insert("status".into(), json!(v));
            }
            if let Some(v) = bank_cache {
                body.insert(
                    "bank_cache".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = bank_repo {
                body.insert(
                    "bank_repo".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(v) = bank_version {
                body.insert(
                    "bank_version".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            let val = api
                .api_json(
                    Method::PATCH,
                    &["projects", &project, "milestones", &id],
                    &[],
                    Some(Value::Object(body)),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or(&id).to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Status", val["status"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        MilestoneCommand::Rm { project, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "milestones", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted milestone", id)], fmt);
            })
        }
        MilestoneCommand::Changelog { project, milestone } => {
            let val = api
                .api_json(
                    Method::GET,
                    &["projects", &project, "milestones", &milestone, "changelog"],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |_| {
                println!("{}", val["markdown"].as_str().unwrap_or(""));
            })
        }
    }
}
