use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use reqwest::Method;
use serde_json::{Value, json};

use crate::{
    client::{config::resolve_cwd_project_with_api, http::ApiClient},
    domain::{
        plan_dag::{CompileOptions, parse_plan_document, sample_plan_toml, validate_plan},
        workflow::slugify,
    },
};

#[derive(Debug, Subcommand)]
pub enum PlanCommand {
    /// Generate a canonical plan.toml scaffold
    Init {
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        #[arg(short = 'p', long)]
        project: Option<String>,
        #[arg(long)]
        slug: Option<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        goal: Option<String>,
        #[arg(long)]
        interactive: bool,
    },
    /// Validate a plan.toml/plan.json file and compute waves and critical path
    Validate {
        file: PathBuf,
        #[arg(short = 'p', long)]
        project: Option<String>,
        #[arg(long)]
        allow_overlap: bool,
        #[arg(long)]
        local_only: bool,
    },
    /// Materialize or idempotently update a deterministic plan on Desk
    Apply {
        file: PathBuf,
        #[arg(short = 'p', long)]
        project: Option<String>,
        #[arg(long)]
        allow_overlap: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        no_attach_spec: bool,
    },
    /// List deterministic plans for a project
    #[command(alias = "list")]
    Ls {
        #[arg(short = 'p', long)]
        project: Option<String>,
    },
    /// Show plan goal, checks, metrics, epics, and tasks
    #[command(aliases = ["get", "info", "view"])]
    Show { key: String },
    /// Render plan hierarchy tree (Plan -> Milestone -> Epic -> Task)
    Tree { key: String },
    /// Show wave-by-wave execution schedule and active agent leases
    Waves { key: String },
    /// List artifacts attached to a plan and its tasks
    Artifacts {
        key: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        include_expired: bool,
    },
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
        PlanCommand::Init {
            out,
            project,
            slug,
            title,
            goal,
            interactive,
        } => run_plan_init(api, global, out, project, slug, title, goal, interactive).await,
        PlanCommand::Validate {
            file,
            project,
            allow_overlap,
            local_only,
        } => run_plan_validate(api, global, file, project, allow_overlap, local_only).await,
        PlanCommand::Apply {
            file,
            project,
            allow_overlap,
            dry_run,
            no_attach_spec,
        } => {
            run_plan_apply(
                api,
                global,
                file,
                project,
                allow_overlap,
                dry_run,
                no_attach_spec,
            )
            .await
        }
        PlanCommand::Ls { project } => run_plan_ls(api, global, project).await,
        PlanCommand::Show { key } => run_plan_show(api, global, key).await,
        PlanCommand::Tree { key } => run_plan_tree(api, global, key).await,
        PlanCommand::Waves { key } => run_plan_waves(api, global, key).await,
        PlanCommand::Artifacts {
            key,
            kind,
            include_expired,
        } => run_plan_artifacts(api, global, key, kind, include_expired).await,
        PlanCommand::Cycle(c) => run_cycle(api, global, c).await,
        PlanCommand::Milestone(m) => run_milestone(api, global, m).await,
    }
}

fn prompt_line(label: &str, default: &str) -> Result<String> {
    eprint!("{label} [{default}]: ");
    io::stderr().flush().ok();
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        Ok(default.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

fn format_hint_for_path(path: &Path) -> Option<&'static str> {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("json") => Some("json"),
        Some("toml") => Some("toml"),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_plan_init(
    api: &ApiClient,
    global: &GlobalArgs,
    out: Option<PathBuf>,
    project: Option<String>,
    slug: Option<String>,
    title: Option<String>,
    goal: Option<String>,
    interactive: bool,
) -> Result<()> {
    let default_proj = resolve_cwd_project_with_api(api, project.as_deref())
        .await
        .unwrap_or_else(|_| "PROJ".to_owned());
    let default_title = title
        .clone()
        .unwrap_or_else(|| "New Deterministic Plan".to_owned());
    let default_slug = slug.clone().unwrap_or_else(|| {
        let s = slugify(&default_title);
        if s.len() >= 2 {
            s
        } else {
            "new-plan".to_owned()
        }
    });
    let default_goal = goal.clone().unwrap_or_else(|| {
        "Deliver verifiable outcome with all required checks passing.".to_owned()
    });

    let (proj, final_slug, final_title, final_goal) = if interactive {
        let p = prompt_line("Project key", &default_proj)?.to_ascii_uppercase();
        let t = prompt_line("Plan title", &default_title)?;
        let derived_slug = slug.unwrap_or_else(|| {
            let s = slugify(&t);
            if s.len() >= 2 { s } else { default_slug }
        });
        let s = prompt_line("Plan slug", &derived_slug)?;
        let g = prompt_line("Verifiable goal", &default_goal)?;
        (p, s, t, g)
    } else {
        (default_proj, default_slug, default_title, default_goal)
    };

    let content = sample_plan_toml(&proj, &final_slug, &final_title, &final_goal);
    if let Some(path) = out {
        std::fs::write(&path, &content)
            .with_context(|| format!("writing plan template to {}", path.display()))?;
        let val = json!({
            "path": path.display().to_string(),
            "project": proj,
            "slug": final_slug,
            "title": final_title,
            "goal": final_goal,
        });
        emit_output(global, &val, |fmt| {
            print_kv(
                &[
                    ("Wrote", path.display().to_string()),
                    ("Project", proj),
                    ("Slug", final_slug),
                    ("Title", final_title),
                ],
                fmt,
            );
        })
    } else {
        let val = json!({
            "project": proj,
            "slug": final_slug,
            "title": final_title,
            "goal": final_goal,
            "toml": content,
        });
        emit_output(global, &val, |_| {
            print!("{}", val["toml"].as_str().unwrap_or(""));
        })
    }
}

async fn resolve_plan_file_project(
    api: &ApiClient,
    explicit: Option<&str>,
    raw: &str,
    format_hint: Option<&str>,
) -> Result<String> {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(p.to_owned());
    }
    if let Ok(doc) = parse_plan_document(raw, format_hint)
        && let Some(p) = doc
            .project
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return Ok(p.to_owned());
    }
    resolve_cwd_project_with_api(api, None).await
}

async fn run_plan_validate(
    api: &ApiClient,
    global: &GlobalArgs,
    file: PathBuf,
    project: Option<String>,
    allow_overlap: bool,
    local_only: bool,
) -> Result<()> {
    let raw = std::fs::read_to_string(&file)
        .with_context(|| format!("reading plan file {}", file.display()))?;
    let format_hint = format_hint_for_path(&file);

    let val = if local_only {
        let doc = parse_plan_document(&raw, format_hint)?;
        let report = validate_plan(doc, CompileOptions { allow_overlap });
        serde_json::to_value(report)?
    } else {
        let proj = resolve_plan_file_project(api, project.as_deref(), &raw, format_hint).await?;
        api.api_json(
            Method::POST,
            &["projects", &proj, "plans", "validate"],
            &[],
            Some(json!({
                "raw": raw,
                "format": format_hint,
                "allow_overlap": allow_overlap,
            })),
        )
        .await?
    };

    let ok = val["ok"].as_bool().unwrap_or(false);
    emit_output(global, &val, |fmt| {
        let cp = val["critical_path"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" -> ")
            })
            .unwrap_or_default();
        let waves_len = val["waves"].as_array().map(Vec::len).unwrap_or(0);
        print_kv(
            &[
                ("Valid", if ok { "yes" } else { "no" }.to_owned()),
                ("Waves", waves_len.to_string()),
                ("Max Parallelism", val["max_parallelism"].to_string()),
                (
                    "Critical Path",
                    if cp.is_empty() { "-".to_owned() } else { cp },
                ),
            ],
            fmt,
        );
        if let Some(errs) = val["errors"].as_array()
            && !errs.is_empty()
        {
            println!("\nErrors:");
            for e in errs {
                println!("  - {}", e.as_str().unwrap_or(""));
            }
        }
        if let Some(warns) = val["warnings"].as_array()
            && !warns.is_empty()
        {
            println!("\nWarnings:");
            for w in warns {
                println!("  - {}", w.as_str().unwrap_or(""));
            }
        }
        if let Some(waves) = val["waves"].as_array()
            && !waves.is_empty()
        {
            println!();
            let mut t = Table::new(&["WAVE", "TASKS"]);
            for w in waves {
                let wnum = format!("W{}", w["wave"].as_u64().unwrap_or(0));
                let tasks = w["task_ids"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                t.row([wnum.as_str(), tasks.as_str()]);
            }
            t.print(fmt);
        }
    })?;

    if !ok {
        bail!("plan validation failed");
    }
    Ok(())
}

async fn run_plan_apply(
    api: &ApiClient,
    global: &GlobalArgs,
    file: PathBuf,
    project: Option<String>,
    allow_overlap: bool,
    dry_run: bool,
    no_attach_spec: bool,
) -> Result<()> {
    let raw = std::fs::read_to_string(&file)
        .with_context(|| format!("reading plan file {}", file.display()))?;
    let format_hint = format_hint_for_path(&file);
    let proj = resolve_plan_file_project(api, project.as_deref(), &raw, format_hint).await?;

    let val = api
        .api_json(
            Method::POST,
            &["projects", &proj, "plans", "apply"],
            &[],
            Some(json!({
                "raw": raw,
                "format": format_hint,
                "allow_overlap": allow_overlap,
                "dry_run": dry_run,
                "attach_spec": !no_attach_spec,
            })),
        )
        .await?;

    emit_output(global, &val, |fmt| {
        let diff = &val["diff"];
        let cp = val["critical_path"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" -> ")
            })
            .unwrap_or_default();
        print_kv(
            &[
                (
                    "Mode",
                    if dry_run { "dry-run" } else { "applied" }.to_owned(),
                ),
                (
                    "Plan Key",
                    val["plan_key"].as_str().unwrap_or("(new)").to_owned(),
                ),
                ("Slug", val["plan_slug"].as_str().unwrap_or("-").to_owned()),
                (
                    "Plan Action",
                    diff["plan_action"].as_str().unwrap_or("-").to_owned(),
                ),
                (
                    "Milestones",
                    format!(
                        "+{} ~{}",
                        diff["milestones_created"], diff["milestones_updated"]
                    ),
                ),
                (
                    "Epics",
                    format!("+{} ~{}", diff["epics_created"], diff["epics_updated"]),
                ),
                (
                    "Tasks",
                    format!("+{} ~{}", diff["tasks_created"], diff["tasks_updated"]),
                ),
                ("Links Synced", diff["links_synced"].to_string()),
                ("Max Parallelism", val["max_parallelism"].to_string()),
                (
                    "Critical Path",
                    if cp.is_empty() { "-".to_owned() } else { cp },
                ),
            ],
            fmt,
        );
        if let Some(tickets) = val["tickets"].as_object()
            && !tickets.is_empty()
        {
            println!();
            let mut t = Table::new(&["LOCAL_ID", "TICKET_KEY"]);
            for (local_id, key) in tickets {
                t.row([local_id.as_str(), key.as_str().unwrap_or("-")]);
            }
            t.print(fmt);
        }
        if let Some(waves) = val["waves"].as_array()
            && !waves.is_empty()
        {
            println!();
            let mut t = Table::new(&["WAVE", "TASKS"]);
            for w in waves {
                let wnum = format!("W{}", w["wave"].as_u64().unwrap_or(0));
                let tasks = w["task_ids"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                t.row([wnum.as_str(), tasks.as_str()]);
            }
            t.print(fmt);
        }
    })
}

async fn run_plan_ls(api: &ApiClient, global: &GlobalArgs, project: Option<String>) -> Result<()> {
    let proj = resolve_cwd_project_with_api(api, project.as_deref()).await?;
    let val = api
        .api_json(Method::GET, &["projects", &proj, "plans"], &[], None)
        .await?;
    emit_output(global, &val, |fmt| {
        let mut t = Table::new(&[
            "KEY",
            "SLUG",
            "TITLE",
            "TASKS",
            "CHECKS",
            "WAVES",
            "ARTIFACTS",
        ]);
        if let Some(arr) = val.as_array() {
            for entry in arr {
                let p = &entry["plan"];
                let m = &entry["metrics"];
                let tasks = format!("{}/{}", m["done_tasks"], m["total_tasks"]);
                let checks = format!("{}/{}", m["checks_passed"], m["checks_total"]);
                let waves = m["waves_count"].to_string();
                let artifacts = m["artifacts_count"].to_string();
                t.row([
                    p["key_text"].as_str().unwrap_or("-"),
                    p["plan_slug"].as_str().unwrap_or("-"),
                    p["title"].as_str().unwrap_or("-"),
                    tasks.as_str(),
                    checks.as_str(),
                    waves.as_str(),
                    artifacts.as_str(),
                ]);
            }
        }
        t.print(fmt);
    })
}

async fn run_plan_show(api: &ApiClient, global: &GlobalArgs, key: String) -> Result<()> {
    let val = api
        .api_json(Method::GET, &["plans", &key], &[], None)
        .await?;
    emit_output(global, &val, |fmt| {
        let p = &val["plan"];
        let m = &val["metrics"];
        print_kv(
            &[
                ("Key", p["key_text"].as_str().unwrap_or(&key).to_owned()),
                ("Slug", p["plan_slug"].as_str().unwrap_or("-").to_owned()),
                ("Title", p["title"].as_str().unwrap_or("-").to_owned()),
                ("State", p["state_name"].as_str().unwrap_or("-").to_owned()),
                ("Goal", p["goal_text"].as_str().unwrap_or("-").to_owned()),
                (
                    "Tasks",
                    format!(
                        "{}/{} done ({} ready, {} blocked, {} claimed)",
                        m["done_tasks"],
                        m["total_tasks"],
                        m["ready_tasks"],
                        m["blocked_tasks"],
                        m["active_claims"]
                    ),
                ),
                (
                    "Checks",
                    format!(
                        "{}/{} passed ({} failed)",
                        m["checks_passed"], m["checks_total"], m["checks_failed"]
                    ),
                ),
                (
                    "Waves",
                    format!(
                        "{} (max parallelism {})",
                        m["waves_count"], m["max_parallelism"]
                    ),
                ),
                ("Artifacts", m["artifacts_count"].to_string()),
            ],
            fmt,
        );

        if let Some(gchecks) = val["goal_checks"].as_array()
            && !gchecks.is_empty()
        {
            println!("\nGoal Checks:");
            let mut t = Table::new(&["CHECK", "KIND", "REQ", "STATUS", "LABEL"]);
            for c in gchecks {
                t.row([
                    c["check_key"].as_str().unwrap_or("-"),
                    c["kind"].as_str().unwrap_or("-"),
                    if c["required"].as_i64().unwrap_or(0) != 0 {
                        "yes"
                    } else {
                        "no"
                    },
                    c["status"].as_str().unwrap_or("-"),
                    c["label"].as_str().unwrap_or("-"),
                ]);
            }
            t.print(fmt);
        }

        if let Some(epics) = val["epics"].as_array()
            && !epics.is_empty()
        {
            println!("\nEpics:");
            let mut t = Table::new(&["KEY", "STATE", "PRIORITY", "TITLE"]);
            for e in epics {
                t.row([
                    e["key_text"].as_str().unwrap_or("-"),
                    e["state_name"].as_str().unwrap_or("-"),
                    e["priority"].as_str().unwrap_or("-"),
                    e["title"].as_str().unwrap_or("-"),
                ]);
            }
            t.print(fmt);
        }

        if let Some(tasks) = val["tasks"].as_array()
            && !tasks.is_empty()
        {
            println!("\nTasks:");
            let mut t = Table::new(&["KEY", "WAVE", "STATE", "PRIORITY", "CLAIMED_BY", "TITLE"]);
            for tk in tasks {
                let wave = tk["wave_index"]
                    .as_i64()
                    .map(|w| format!("W{w}"))
                    .unwrap_or_else(|| "-".into());
                t.row([
                    tk["key_text"].as_str().unwrap_or("-"),
                    wave.as_str(),
                    tk["state_name"].as_str().unwrap_or("-"),
                    tk["priority"].as_str().unwrap_or("-"),
                    tk["claimed_by"].as_str().unwrap_or("-"),
                    tk["title"].as_str().unwrap_or("-"),
                ]);
            }
            t.print(fmt);
        }
    })
}

async fn run_plan_tree(api: &ApiClient, global: &GlobalArgs, key: String) -> Result<()> {
    let val = api
        .api_json(Method::GET, &["plans", &key], &[], None)
        .await?;
    emit_output(global, &val, |_| {
        let p = &val["plan"];
        let plan_id = p["id"].as_str().unwrap_or("");
        let plan_key = p["key_text"].as_str().unwrap_or(&key);
        let plan_title = p["title"].as_str().unwrap_or("-");
        let plan_state = p["state_slug"].as_str().unwrap_or("-");
        println!("{plan_key}  {plan_title} [{plan_state}]");
        if let Some(goal) = p["goal_text"].as_str().filter(|g| !g.trim().is_empty()) {
            println!("  Goal: {goal}");
        }

        // Index runtime wave metadata (blockers, active claim) by task id.
        let mut wave_meta: HashMap<&str, &Value> = HashMap::new();
        if let Some(waves) = val["waves"].as_array() {
            for w in waves {
                if let Some(items) = w["items"].as_array() {
                    for it in items {
                        if let Some(tid) = it["ticket"]["id"].as_str() {
                            wave_meta.insert(tid, it);
                        }
                    }
                }
            }
        }

        let epics = val["epics"].as_array().cloned().unwrap_or_default();
        let tasks = val["tasks"].as_array().cloned().unwrap_or_default();
        let milestones = val["milestones"].as_array().cloned().unwrap_or_default();

        let mut tasks_by_parent: HashMap<String, Vec<&Value>> = HashMap::new();
        for tk in &tasks {
            let pid = tk["parent_id"].as_str().unwrap_or(plan_id).to_owned();
            tasks_by_parent.entry(pid).or_default().push(tk);
        }

        let format_task_line = |tk: &Value| -> String {
            let k = tk["key_text"].as_str().unwrap_or("-");
            let title = tk["title"].as_str().unwrap_or("-");
            let state = tk["state_slug"].as_str().unwrap_or("-");
            let wave = tk["wave_index"]
                .as_i64()
                .map(|w| format!(" [W{w}]"))
                .unwrap_or_default();
            let tid = tk["id"].as_str().unwrap_or("");
            let meta = wave_meta.get(tid).copied();
            let claimed = if meta.and_then(|m| m["is_claimed"].as_bool()) == Some(true) {
                let by = tk["claimed_by"].as_str().unwrap_or("agent");
                let ag = tk["claim_agent_id"]
                    .as_str()
                    .map(|a| format!("/{a}"))
                    .unwrap_or_default();
                format!(" [claimed:{by}{ag}]")
            } else {
                String::new()
            };
            let blockers = meta
                .and_then(|m| m["blockers"].as_array())
                .map(|b| {
                    b.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|s| !s.is_empty())
                .map(|s| format!(" [blocked:{s}]"))
                .unwrap_or_default();
            format!("{k}{wave} [{state}]{claimed}{blockers} {title}")
        };

        let mut epics_by_ms: BTreeMap<Option<String>, Vec<&Value>> = BTreeMap::new();
        for ep in &epics {
            let mid = ep["milestone_id"].as_str().map(ToOwned::to_owned);
            epics_by_ms.entry(mid).or_default().push(ep);
        }

        let ms_map: HashMap<&str, &Value> = milestones
            .iter()
            .filter_map(|m| m["id"].as_str().map(|id| (id, m)))
            .collect();

        let direct_tasks = tasks_by_parent.get(plan_id).cloned().unwrap_or_default();

        let mut sections: Vec<(Option<String>, Vec<&Value>)> = epics_by_ms.into_iter().collect();
        sections.sort_by(|a, b| a.0.cmp(&b.0));

        let total_top = sections.len() + usize::from(!direct_tasks.is_empty());
        let mut top_idx = 0usize;

        for (ms_opt, ms_epics) in sections {
            top_idx += 1;
            let is_last_top = top_idx == total_top;
            if let Some(ref mid) = ms_opt
                && let Some(ms) = ms_map.get(mid.as_str())
            {
                let branch = if is_last_top {
                    "└──"
                } else {
                    "├──"
                };
                let cont = if is_last_top { "    " } else { "│   " };
                let ms_name = ms["name"].as_str().unwrap_or("-");
                let target = ms["target_date"]
                    .as_str()
                    .map(|d| format!(" (target {d})"))
                    .unwrap_or_default();
                println!("{branch} Milestone: {ms_name}{target}");
                for (ei, ep) in ms_epics.iter().enumerate() {
                    let last_ep = ei + 1 == ms_epics.len();
                    let eb = if last_ep { "└──" } else { "├──" };
                    let ec = if last_ep { "    " } else { "│   " };
                    let ek = ep["key_text"].as_str().unwrap_or("-");
                    let et = ep["title"].as_str().unwrap_or("-");
                    let es = ep["state_slug"].as_str().unwrap_or("-");
                    println!("{cont}{eb} {ek} [epic] [{es}] {et}");
                    let eid = ep["id"].as_str().unwrap_or("");
                    if let Some(etasks) = tasks_by_parent.get(eid) {
                        for (ti, tk) in etasks.iter().enumerate() {
                            let tb = if ti + 1 == etasks.len() {
                                "└──"
                            } else {
                                "├──"
                            };
                            println!("{cont}{ec}{tb} {}", format_task_line(tk));
                        }
                    }
                }
            } else {
                for (ei, ep) in ms_epics.iter().enumerate() {
                    let last_ep = is_last_top && ei + 1 == ms_epics.len();
                    let eb = if last_ep { "└──" } else { "├──" };
                    let ec = if last_ep { "    " } else { "│   " };
                    let ek = ep["key_text"].as_str().unwrap_or("-");
                    let et = ep["title"].as_str().unwrap_or("-");
                    let es = ep["state_slug"].as_str().unwrap_or("-");
                    println!("{eb} {ek} [epic] [{es}] {et}");
                    let eid = ep["id"].as_str().unwrap_or("");
                    if let Some(etasks) = tasks_by_parent.get(eid) {
                        for (ti, tk) in etasks.iter().enumerate() {
                            let tb = if ti + 1 == etasks.len() {
                                "└──"
                            } else {
                                "├──"
                            };
                            println!("{ec}{tb} {}", format_task_line(tk));
                        }
                    }
                }
            }
        }

        for (ti, tk) in direct_tasks.iter().enumerate() {
            let tb = if ti + 1 == direct_tasks.len() {
                "└──"
            } else {
                "├──"
            };
            println!("{tb} {}", format_task_line(tk));
        }
    })
}

async fn run_plan_waves(api: &ApiClient, global: &GlobalArgs, key: String) -> Result<()> {
    let val = api
        .api_json(Method::GET, &["plans", &key, "waves"], &[], None)
        .await?;
    emit_output(global, &val, |fmt| {
        let m = &val["metrics"];
        print_kv(
            &[
                (
                    "Plan",
                    format!(
                        "{} — {}",
                        val["plan_key"].as_str().unwrap_or(&key),
                        val["plan_title"].as_str().unwrap_or("-")
                    ),
                ),
                ("Goal", val["goal"].as_str().unwrap_or("-").to_owned()),
                ("Waves", m["waves_count"].to_string()),
                ("Ready", m["ready_tasks"].to_string()),
                ("Blocked", m["blocked_tasks"].to_string()),
                ("Active Leases", m["active_claims"].to_string()),
            ],
            fmt,
        );
        println!();
        let mut t = Table::new(&[
            "WAVE", "KEY", "STATUS", "STATE", "LEASE", "BLOCKERS", "TITLE",
        ]);
        if let Some(waves) = val["waves"].as_array() {
            for w in waves {
                let wlabel = format!("W{}", w["wave"].as_i64().unwrap_or(0));
                if let Some(items) = w["items"].as_array() {
                    for it in items {
                        let tk = &it["ticket"];
                        let status = if tk["state_category"].as_str() == Some("completed") {
                            "DONE"
                        } else if it["is_claimed"].as_bool() == Some(true) {
                            "CLAIMED"
                        } else if it["is_ready"].as_bool() == Some(true) {
                            "READY"
                        } else if it["is_blocked"].as_bool() == Some(true) {
                            "BLOCKED"
                        } else {
                            "OPEN"
                        };
                        let lease = if it["is_claimed"].as_bool() == Some(true) {
                            let by = tk["claimed_by"].as_str().unwrap_or("-");
                            match tk["claim_agent_id"].as_str() {
                                Some(ag) => format!("{by} ({ag})"),
                                None => by.to_owned(),
                            }
                        } else {
                            "-".to_owned()
                        };
                        let blockers = it["blockers"]
                            .as_array()
                            .map(|b| {
                                b.iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join(",")
                            })
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "-".to_owned());
                        t.row([
                            wlabel.as_str(),
                            tk["key_text"].as_str().unwrap_or("-"),
                            status,
                            tk["state_name"].as_str().unwrap_or("-"),
                            lease.as_str(),
                            blockers.as_str(),
                            tk["title"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
            }
        }
        t.print(fmt);

        if let Some(leases) = val["active_leases"].as_array()
            && !leases.is_empty()
        {
            println!("\nActive Leases:");
            let mut lt = Table::new(&["KEY", "CLAIMED_BY", "AGENT", "BRANCH", "EXPIRES_AT"]);
            for l in leases {
                lt.row([
                    l["key"].as_str().unwrap_or("-"),
                    l["claimed_by"].as_str().unwrap_or("-"),
                    l["claim_agent_id"].as_str().unwrap_or("-"),
                    l["claim_branch"].as_str().unwrap_or("-"),
                    l["claim_expires_at"].as_str().unwrap_or("-"),
                ]);
            }
            lt.print(fmt);
        }
    })
}

async fn run_plan_artifacts(
    api: &ApiClient,
    global: &GlobalArgs,
    key: String,
    kind: Option<String>,
    include_expired: bool,
) -> Result<()> {
    let mut params: Vec<(&str, &str)> = Vec::new();
    if let Some(ref k) = kind {
        params.push(("kind", k.as_str()));
    }
    if include_expired {
        params.push(("include_expired", "true"));
    }
    let val = api
        .api_json(Method::GET, &["plans", &key, "artifacts"], &params, None)
        .await?;
    emit_output(global, &val, |fmt| {
        let mut t = Table::new(&[
            "ID", "TICKET", "KIND", "FILENAME", "SIZE", "STATE", "PINNED", "EXPIRES",
        ]);
        if let Some(arr) = val.as_array() {
            for a in arr {
                let pinned = if a["pinned"].as_i64().unwrap_or(0) != 0 {
                    "yes"
                } else {
                    "no"
                };
                let size = a["size_bytes"].to_string();
                let expires = a["expires_at"].as_str().unwrap_or("forever");
                t.row([
                    a["id"].as_str().unwrap_or("-"),
                    a["ticket_key"].as_str().unwrap_or("-"),
                    a["kind"].as_str().unwrap_or("attachment"),
                    a["filename"].as_str().unwrap_or("-"),
                    size.as_str(),
                    a["state"].as_str().unwrap_or("active"),
                    pinned,
                    expires,
                ]);
            }
        }
        t.print(fmt);
    })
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
