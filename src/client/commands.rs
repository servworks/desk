use std::io::Read;

use anyhow::Result;
use clap::Subcommand;
use reqwest::Method;
use serde_json::{Value, json};

use crate::client::http::{ApiClient, print_json};

#[derive(Debug, Subcommand)]
pub enum ProjectCommand {
    /// List projects
    List,
    /// Create a new project
    Create {
        key: String,
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        repo: Option<String>,
    },
    /// View project metadata and workflow states
    View { key: String },
}

#[derive(Debug, Subcommand)]
pub enum TicketCommand {
    /// Fetch compact agent-ready context bundle for a ticket
    Context { key: String },
}

#[derive(Debug, Subcommand)]
pub enum CycleCommand {
    /// List cycles for a project
    List { project: String },
    /// Create a cycle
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
    },
    /// Close a cycle and roll unfinished tickets forward
    Rollover {
        project: String,
        cycle_id: String,
        #[arg(long)]
        target: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum MilestoneCommand {
    /// List milestones for a project
    List { project: String },
    /// Create a milestone (optionally linked to a Bank release)
    Create {
        project: String,
        name: String,
        #[arg(long)]
        target_date: Option<String>,
        #[arg(long)]
        bank_cache: Option<String>,
        #[arg(long)]
        bank_repo: Option<String>,
        #[arg(long)]
        bank_version: Option<String>,
    },
    /// Generate Markdown changelog for a milestone
    Changelog { project: String, milestone: String },
}

#[derive(Debug, Subcommand)]
pub enum ApiCommand {
    /// Fetch OpenAPI 3.1 schema document
    Schema,
}

pub async fn run_project(api: &ApiClient, cmd: ProjectCommand, json_out: bool) -> Result<()> {
    match cmd {
        ProjectCommand::List => {
            let val = api.api_json(Method::GET, &["projects"], &[], None).await?;
            if json_out {
                return print_json(&val);
            }
            if let Some(arr) = val.as_array() {
                for p in arr {
                    println!(
                        "{:<10} {:<24} {}",
                        p["key"].as_str().unwrap_or(""),
                        p["name"].as_str().unwrap_or(""),
                        p["repo_binding"].as_str().unwrap_or("-")
                    );
                }
            }
            Ok(())
        }
        ProjectCommand::Create {
            key,
            name,
            description,
            repo,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects"],
                    &[],
                    Some(json!({
                        "key": key,
                        "name": name,
                        "description": description,
                        "repo_binding": repo,
                    })),
                )
                .await?;
            print_json(&val)
        }
        ProjectCommand::View { key } => {
            let val = api
                .api_json(Method::GET, &["projects", &key], &[], None)
                .await?;
            print_json(&val)
        }
    }
}

pub async fn run_list_tickets(
    api: &ApiClient,
    project: Option<String>,
    mine: bool,
    query_terms: Vec<String>,
    json_out: bool,
) -> Result<()> {
    let mut dql = query_terms.join(" ");
    if mine {
        if !dql.is_empty() {
            dql.push(' ');
        }
        dql.push_str("assignee:@me status:open");
    }
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(ref p) = project {
        query.push(("project", p.as_str()));
    }
    if !dql.trim().is_empty() {
        query.push(("q", dql.as_str()));
    }
    let val = api
        .api_json(Method::GET, &["tickets"], &query, None)
        .await?;
    if json_out {
        return print_json(&val);
    }
    if let Some(arr) = val.as_array() {
        for t in arr {
            println!(
                "{:<10} [{:<11}] {:<6} {:<12} {}",
                t["key_text"].as_str().unwrap_or(""),
                t["state_name"].as_str().unwrap_or(""),
                t["priority"].as_str().unwrap_or(""),
                t["assignee"].as_str().unwrap_or("-"),
                t["title"].as_str().unwrap_or(""),
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_new_ticket(
    api: &ApiClient,
    project: String,
    title: String,
    kind: String,
    priority: String,
    state: Option<String>,
    assignee: Option<String>,
    parent: Option<String>,
    labels: Vec<String>,
    body: Option<String>,
    json_out: bool,
) -> Result<()> {
    let description_md = match body.as_deref() {
        Some("-") => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            s
        }
        Some(s) => s.to_owned(),
        None => String::new(),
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
                "labels": labels,
            })),
        )
        .await?;
    if json_out {
        return print_json(&val);
    }
    println!(
        "Created {} — {}",
        val["key_text"].as_str().unwrap_or(""),
        val["title"].as_str().unwrap_or("")
    );
    Ok(())
}

pub async fn run_view_ticket(api: &ApiClient, key: String, json_out: bool) -> Result<()> {
    let val = api
        .api_json(Method::GET, &["tickets", &key], &[], None)
        .await?;
    if json_out {
        return print_json(&val);
    }
    let t = &val["ticket"];
    println!(
        "{} — {}",
        t["key_text"].as_str().unwrap_or(&key),
        t["title"].as_str().unwrap_or("")
    );
    println!(
        "State: {}  Priority: {}  Kind: {}  Assignee: {}",
        t["state_name"].as_str().unwrap_or("-"),
        t["priority"].as_str().unwrap_or("-"),
        t["kind"].as_str().unwrap_or("-"),
        t["assignee"].as_str().unwrap_or("unassigned"),
    );
    let desc = t["description_md"].as_str().unwrap_or("");
    if !desc.trim().is_empty() {
        println!("\n{desc}");
    }
    if let Some(dls) = val["dev_links"].as_array()
        && !dls.is_empty()
    {
        println!("\nDev Links:");
        for dl in dls {
            println!(
                "  - [{}/{}] {} ({}) {}",
                dl["provider"].as_str().unwrap_or(""),
                dl["kind"].as_str().unwrap_or(""),
                dl["title"].as_str().unwrap_or(""),
                dl["status"].as_str().unwrap_or(""),
                dl["url"].as_str().unwrap_or(""),
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_edit_ticket(
    api: &ApiClient,
    key: String,
    title: Option<String>,
    state: Option<String>,
    priority: Option<String>,
    assignee: Option<String>,
    cycle_id: Option<String>,
    milestone_id: Option<String>,
    json_out: bool,
) -> Result<()> {
    let mut patch = serde_json::Map::new();
    if let Some(t) = title {
        patch.insert("title".into(), json!(t));
    }
    if let Some(s) = state {
        patch.insert("state".into(), json!(s));
    }
    if let Some(p) = priority {
        patch.insert("priority".into(), json!(p));
    }
    if let Some(a) = assignee {
        patch.insert(
            "assignee".into(),
            if a == "none" { Value::Null } else { json!(a) },
        );
    }
    if let Some(c) = cycle_id {
        patch.insert(
            "cycle_id".into(),
            if c == "none" { Value::Null } else { json!(c) },
        );
    }
    if let Some(m) = milestone_id {
        patch.insert(
            "milestone_id".into(),
            if m == "none" { Value::Null } else { json!(m) },
        );
    }
    let val = api
        .api_json(
            Method::PATCH,
            &["tickets", &key],
            &[],
            Some(Value::Object(patch)),
        )
        .await?;
    if json_out {
        return print_json(&val);
    }
    println!(
        "Updated {} [{}]",
        val["key_text"].as_str().unwrap_or(&key),
        val["state_name"].as_str().unwrap_or("")
    );
    Ok(())
}

pub async fn run_move_ticket(
    api: &ApiClient,
    key: String,
    state: String,
    json_out: bool,
) -> Result<()> {
    let val = api
        .api_json(
            Method::POST,
            &["tickets", &key, "move"],
            &[],
            Some(json!({ "state": state })),
        )
        .await?;
    if json_out {
        return print_json(&val);
    }
    println!(
        "Moved {} -> {}",
        val["key_text"].as_str().unwrap_or(&key),
        val["state_name"].as_str().unwrap_or(&state)
    );
    Ok(())
}

pub async fn run_start_ticket(api: &ApiClient, key: String, json_out: bool) -> Result<()> {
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
    if json_out {
        return print_json(&ctx);
    }
    println!("Started {key}");
    println!("  {}", ctx["git_checkout_cmd"].as_str().unwrap_or(""));
    println!("  {}", ctx["jj_new_cmd"].as_str().unwrap_or(""));
    Ok(())
}

pub async fn run_comment(api: &ApiClient, key: String, text: String, json_out: bool) -> Result<()> {
    let val = api
        .api_json(
            Method::POST,
            &["tickets", &key, "comments"],
            &[],
            Some(json!({ "body_md": text })),
        )
        .await?;
    if json_out {
        return print_json(&val);
    }
    println!("Commented on {key}");
    Ok(())
}

pub async fn run_link(
    api: &ApiClient,
    key: String,
    blocks: Option<String>,
    relates: Option<String>,
    duplicates: Option<String>,
    json_out: bool,
) -> Result<()> {
    let (kind, target) = if let Some(t) = blocks {
        ("blocks", t)
    } else if let Some(t) = relates {
        ("relates_to", t)
    } else if let Some(t) = duplicates {
        ("duplicates", t)
    } else {
        anyhow::bail!("specify one of --blocks, --relates, or --duplicates");
    };
    let val = api
        .api_json(
            Method::POST,
            &["tickets", &key, "links"],
            &[],
            Some(json!({ "target": target, "kind": kind })),
        )
        .await?;
    if json_out {
        return print_json(&val);
    }
    println!("Linked {key} --{kind}--> {target}");
    Ok(())
}

pub async fn run_cycle(api: &ApiClient, cmd: CycleCommand, json_out: bool) -> Result<()> {
    match cmd {
        CycleCommand::List { project } => {
            let val = api
                .api_json(Method::GET, &["projects", &project, "cycles"], &[], None)
                .await?;
            print_json(&val)
        }
        CycleCommand::Create {
            project,
            name,
            starts,
            ends,
            status,
            goal,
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
                    })),
                )
                .await?;
            if json_out {
                print_json(&val)
            } else {
                println!("Created cycle {} ({})", val["name"], val["id"]);
                Ok(())
            }
        }
        CycleCommand::Rollover {
            project,
            cycle_id,
            target,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "cycles", &cycle_id, "rollover"],
                    &[],
                    Some(json!({ "target_cycle_id": target })),
                )
                .await?;
            print_json(&val)
        }
    }
}

pub async fn run_milestone(api: &ApiClient, cmd: MilestoneCommand, json_out: bool) -> Result<()> {
    match cmd {
        MilestoneCommand::List { project } => {
            let val = api
                .api_json(
                    Method::GET,
                    &["projects", &project, "milestones"],
                    &[],
                    None,
                )
                .await?;
            print_json(&val)
        }
        MilestoneCommand::Create {
            project,
            name,
            target_date,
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
                        "target_date": target_date,
                        "bank_cache": bank_cache,
                        "bank_repo": bank_repo,
                        "bank_version": bank_version,
                    })),
                )
                .await?;
            print_json(&val)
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
            if json_out {
                print_json(&val)
            } else {
                println!("{}", val["markdown"].as_str().unwrap_or(""));
                Ok(())
            }
        }
    }
}
