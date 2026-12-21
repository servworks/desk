use anyhow::{Context, Result};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use reqwest::Method;
use serde_json::{Value, json};

use crate::client::http::ApiClient;

#[derive(Debug, Subcommand)]
pub enum WorkspaceCommand {
    /// Manage personal notification inbox
    #[command(subcommand)]
    Inbox(InboxCommand),
    /// Manage saved DQL views
    #[command(subcommand)]
    View(ViewCommand),
    /// Manage dashboards and widgets
    #[command(subcommand)]
    Dashboard(DashboardCommand),
    /// Stream live server-sent events
    Events {
        #[arg(short = 'p', long)]
        project: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Debug, Subcommand)]
pub enum InboxCommand {
    #[command(alias = "list")]
    Ls,
    Read {
        id: String,
    },
    #[command(name = "read-all")]
    ReadAll,
}

#[derive(Debug, Subcommand)]
pub enum ViewCommand {
    #[command(alias = "list")]
    Ls,
    #[command(aliases = ["add", "new"])]
    Create {
        name: String,
        #[arg(short = 'p', long)]
        project: Option<String>,
        #[arg(long, default_value = "")]
        query: String,
        #[arg(long, default_value = "board")]
        layout: String,
        #[arg(long, default_value = "state")]
        group_by: String,
        #[arg(long)]
        shared: bool,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: String },
}

#[derive(Debug, Subcommand)]
pub enum DashboardCommand {
    #[command(alias = "list")]
    Ls,
    #[command(aliases = ["add", "new"])]
    Create {
        name: String,
        #[arg(short = 'p', long)]
        project: Option<String>,
        #[arg(long)]
        shared: bool,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: String },
    /// Add a widget to a dashboard
    Widget {
        dashboard_id: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "{}")]
        config_json: String,
    },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: WorkspaceCommand) -> Result<()> {
    match cmd {
        WorkspaceCommand::Inbox(sub) => match sub {
            InboxCommand::Ls => {
                let val = api.api_json(Method::GET, &["inbox"], &[], None).await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "TICKET", "KIND", "ACTOR", "READ", "TITLE"]);
                    if let Some(arr) = val.as_array() {
                        for n in arr {
                            t.row([
                                n["id"].as_str().unwrap_or("-"),
                                n["ticket_key"].as_str().unwrap_or("-"),
                                n["kind"].as_str().unwrap_or("-"),
                                n["actor"].as_str().unwrap_or("-"),
                                if n["read_at"].is_null() { "no" } else { "yes" },
                                n["title"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            InboxCommand::Read { id } => {
                let val = api
                    .api_json(Method::POST, &["inbox", &id, "read"], &[], Some(json!({})))
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Marked read", id)], fmt);
                })
            }
            InboxCommand::ReadAll => {
                let val = api
                    .api_json(Method::POST, &["inbox", "read-all"], &[], Some(json!({})))
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Marked read", val["marked_read"].to_string())], fmt);
                })
            }
        },
        WorkspaceCommand::View(sub) => match sub {
            ViewCommand::Ls => {
                let val = api.api_json(Method::GET, &["views"], &[], None).await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "NAME", "LAYOUT", "SHARED", "QUERY"]);
                    if let Some(arr) = val.as_array() {
                        for v in arr {
                            t.row([
                                v["id"].as_str().unwrap_or("-"),
                                v["name"].as_str().unwrap_or("-"),
                                v["layout"].as_str().unwrap_or("-"),
                                if v["shared"].as_i64().unwrap_or(0) != 0 {
                                    "yes"
                                } else {
                                    "no"
                                },
                                v["query"].as_str().unwrap_or(""),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            ViewCommand::Create {
                name,
                project,
                query,
                layout,
                group_by,
                shared,
            } => {
                let val = api
                    .api_json(
                        Method::POST,
                        &["views"],
                        &[],
                        Some(json!({
                            "project_key": project,
                            "name": name,
                            "query": query,
                            "layout": layout,
                            "group_by": group_by,
                            "shared": shared,
                        })),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                            ("Layout", val["layout"].as_str().unwrap_or("-").to_owned()),
                        ],
                        fmt,
                    );
                })
            }
            ViewCommand::Rm { id } => {
                let val = api
                    .api_json(Method::DELETE, &["views", &id], &[], None)
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted view", id)], fmt);
                })
            }
        },
        WorkspaceCommand::Dashboard(sub) => match sub {
            DashboardCommand::Ls => {
                let val = api
                    .api_json(Method::GET, &["dashboards"], &[], None)
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "NAME", "OWNER", "SHARED", "WIDGETS"]);
                    if let Some(arr) = val.as_array() {
                        for entry in arr {
                            let d = &entry["dashboard"];
                            let widgets = entry["widgets"]
                                .as_array()
                                .map(|w| w.len().to_string())
                                .unwrap_or_else(|| "0".into());
                            t.row([
                                d["id"].as_str().unwrap_or("-"),
                                d["name"].as_str().unwrap_or("-"),
                                d["owner"].as_str().unwrap_or("-"),
                                if d["shared"].as_i64().unwrap_or(0) != 0 {
                                    "yes"
                                } else {
                                    "no"
                                },
                                &widgets,
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            DashboardCommand::Create {
                name,
                project,
                shared,
            } => {
                let val = api
                    .api_json(
                        Method::POST,
                        &["dashboards"],
                        &[],
                        Some(json!({
                            "project_key": project,
                            "name": name,
                            "shared": shared,
                        })),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ],
                        fmt,
                    );
                })
            }
            DashboardCommand::Rm { id } => {
                let val = api
                    .api_json(Method::DELETE, &["dashboards", &id], &[], None)
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted dashboard", id)], fmt);
                })
            }
            DashboardCommand::Widget {
                dashboard_id,
                kind,
                title,
                config_json,
            } => {
                let config: Value =
                    serde_json::from_str(&config_json).context("parsing --config-json")?;
                let val = api
                    .api_json(
                        Method::POST,
                        &["dashboards", &dashboard_id, "widgets"],
                        &[],
                        Some(json!({
                            "kind": kind,
                            "title": title,
                            "config": config,
                        })),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            ("Kind", val["kind"].as_str().unwrap_or("-").to_owned()),
                            ("Title", val["title"].as_str().unwrap_or("-").to_owned()),
                        ],
                        fmt,
                    );
                })
            }
        },
        WorkspaceCommand::Events { project, limit } => {
            let mut query: Vec<(&str, &str)> = Vec::new();
            if let Some(ref p) = project {
                query.push(("project", p.as_str()));
            }
            let mut resp = api.open_sse_stream(&["events"], &query).await?;
            let mut buf = String::new();
            let mut seen = 0usize;
            while let Some(chunk) = resp.chunk().await? {
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(pos) = buf.find('\n') {
                    let line = buf[..pos].trim_end_matches('\r').to_owned();
                    buf.drain(..=pos);
                    if let Some(data) = line.strip_prefix("data:") {
                        let trimmed = data.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if global.is_json() {
                            let parsed: Value = serde_json::from_str(trimmed)
                                .unwrap_or_else(|_| json!({ "raw": trimmed }));
                            println!("{}", serde_json::to_string(&parsed)?);
                        } else if !global.quiet {
                            println!("{trimmed}");
                        }
                        seen += 1;
                        if let Some(max) = limit
                            && seen >= max
                        {
                            return Ok(());
                        }
                    }
                }
            }
            Ok(())
        }
    }
}
