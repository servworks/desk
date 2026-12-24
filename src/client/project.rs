use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use reqwest::Method;
use serde_json::{Value, json};

use crate::client::{
    config::{
        derive_project_key_from_remote, derive_project_name_from_remote, detect_cwd_git_remote,
        remotes_match, write_local_git_project,
    },
    http::ApiClient,
};

#[derive(Debug, Subcommand)]
pub enum ProjectCommand {
    /// Attach or create a Desk project for the current Git repo and write desk.project to .git/config
    Init {
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        name: Option<String>,
        /// Ticket storage mode (`local` or `git`)
        #[arg(long, default_value = "local")]
        storage: String,
        /// Git provider (`veco`, `github`, `gitlab`, `gitea`, `git`)
        #[arg(long)]
        provider: Option<String>,
        /// Orphan Git ref when `--storage git` is enabled
        #[arg(long, default_value = "refs/desk/state")]
        git_ref: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// List projects
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        include_archived: bool,
    },
    /// Show project metadata, states, labels, and configuration
    #[command(aliases = ["get", "info", "view"])]
    Show { key: String },
    /// Create a new Git-backed project
    #[command(aliases = ["add", "new"])]
    Create {
        key: String,
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        icon: Option<String>,
        #[arg(long)]
        color: Option<String>,
        #[arg(long)]
        visibility: Option<String>,
        /// Required Git repository (`owner/repo` on Veco or full Git URL)
        #[arg(long)]
        repo: String,
        /// Git provider (`veco`, `github`, `gitlab`, `gitea`, `git`)
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        git_account_id: Option<String>,
        /// Ticket storage mode (`local` or `git`)
        #[arg(long, default_value = "local")]
        storage: String,
        /// Orphan Git ref when `--storage git` is enabled
        #[arg(long, default_value = "refs/desk/state")]
        git_ref: String,
        /// Default retention period in days for non-pinned artifacts
        #[arg(long, conflicts_with = "artifact_retention_forever")]
        artifact_retention_days: Option<i64>,
        /// Keep non-pinned artifacts forever (NULL retention)
        #[arg(long, conflicts_with = "artifact_retention_days")]
        artifact_retention_forever: bool,
        /// Require all required verification checks to pass before closing tickets
        #[arg(long)]
        require_checks_on_close: Option<bool>,
    },
    /// Edit project settings
    #[command(aliases = ["set", "update"])]
    Edit {
        key: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        icon: Option<String>,
        #[arg(long)]
        color: Option<String>,
        #[arg(long)]
        visibility: Option<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        git_account_id: Option<String>,
        #[arg(long)]
        storage: Option<String>,
        #[arg(long)]
        git_ref: Option<String>,
        #[arg(long)]
        enforce_transitions: Option<bool>,
        /// Default retention period in days for non-pinned artifacts
        #[arg(long, conflicts_with = "artifact_retention_forever")]
        artifact_retention_days: Option<i64>,
        /// Keep non-pinned artifacts forever (NULL retention)
        #[arg(long, conflicts_with = "artifact_retention_days")]
        artifact_retention_forever: bool,
        /// Require all required verification checks to pass before closing tickets
        #[arg(long)]
        require_checks_on_close: Option<bool>,
        #[arg(long)]
        archived: Option<bool>,
    },
    /// Delete a project (admin)
    #[command(aliases = ["delete", "remove"])]
    Rm { key: String },
    /// Discover Git repositories from configured providers (default: veco)
    Repos {
        #[arg(long, default_value = "veco")]
        provider: String,
        #[arg(long)]
        account_id: Option<String>,
        #[arg(long)]
        query: Option<String>,
    },
    /// Sync a project's tickets with its orphan Git ref (`refs/desk/state`)
    Sync { key: String },
    /// Inspect bound Git repository and sync state for a project
    #[command(name = "git-state")]
    GitState { key: String },
    /// Show project dashboard summary metrics
    Dashboard { key: String },
    /// Fetch agile report (burndown|burnup|velocity|cfd|cycle-time|created-vs-resolved)
    Report {
        project: String,
        kind: String,
        #[arg(long)]
        cycle_id: Option<String>,
        #[arg(long)]
        days: Option<i64>,
    },
    /// Import tickets from Desk JSON, CSV, or Jira JSON
    Import {
        project: String,
        file: PathBuf,
        /// Input data format (`json`, `csv`, or `jira`)
        #[arg(long = "from", default_value = "json")]
        input_format: String,
    },
    /// Export project tickets as JSON or CSV
    Export {
        project: String,
        /// Export data format (`json` or `csv`)
        #[arg(long = "as", default_value = "json")]
        export_format: String,
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
    },
    /// Manage workflow states
    #[command(subcommand)]
    State(ProjectStateCommand),
    /// Manage project labels
    #[command(subcommand)]
    Label(ProjectLabelCommand),
    /// Manage custom fields
    #[command(subcommand)]
    Field(ProjectFieldCommand),
    /// Manage project components
    #[command(subcommand)]
    Component(ProjectComponentCommand),
    /// Manage ticket templates
    #[command(subcommand)]
    Template(ProjectTemplateCommand),
    /// Manage automation rules
    #[command(subcommand)]
    Automation(ProjectAutomationCommand),
    /// Manage workflow transitions
    #[command(subcommand)]
    Transition(ProjectTransitionCommand),
    /// Manage project RBAC members
    #[command(subcommand)]
    Member(ProjectMemberCommand),
    /// Manage SLA policies
    #[command(subcommand)]
    Sla(ProjectSlaCommand),
    /// Manage and submit intake forms
    #[command(subcommand)]
    Intake(ProjectIntakeCommand),
}

#[derive(Debug, Subcommand)]
pub enum ProjectStateCommand {
    #[command(alias = "list")]
    Ls { project: String },
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        name: String,
        #[arg(long)]
        category: String,
        #[arg(long)]
        color: Option<String>,
        #[arg(long)]
        position: Option<i64>,
        #[arg(long)]
        wip_limit: Option<i64>,
        #[arg(long)]
        default: bool,
    },
    #[command(aliases = ["set", "update"])]
    Edit {
        project: String,
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        color: Option<String>,
        #[arg(long)]
        position: Option<i64>,
        #[arg(long)]
        wip_limit: Option<i64>,
        #[arg(long)]
        clear_wip_limit: bool,
        #[arg(long)]
        default: Option<bool>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum ProjectLabelCommand {
    #[command(alias = "list")]
    Ls { project: String },
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        name: String,
        #[arg(long)]
        color: Option<String>,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        global: bool,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum ProjectFieldCommand {
    #[command(alias = "list")]
    Ls { project: String },
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        name: String,
        #[arg(long = "type")]
        field_type: String,
        #[arg(long = "option")]
        options: Vec<String>,
        #[arg(long)]
        required: bool,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum ProjectComponentCommand {
    #[command(alias = "list")]
    Ls { project: String },
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        lead: Option<String>,
        #[arg(long, default_value = "project_default")]
        mode: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum ProjectTemplateCommand {
    #[command(alias = "list")]
    Ls { project: String },
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        name: String,
        #[arg(long, default_value = "task")]
        kind: String,
        #[arg(long, default_value = "medium")]
        priority: String,
        #[arg(long, default_value = "")]
        title_prefix: String,
        #[arg(long, default_value = "")]
        body: String,
        #[arg(long = "label")]
        labels: Vec<String>,
        #[arg(long = "checklist")]
        checklist: Vec<String>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum ProjectAutomationCommand {
    #[command(alias = "list")]
    Ls { project: String },
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        name: String,
        #[arg(long)]
        trigger: String,
        #[arg(long, default_value = "{}")]
        condition_json: String,
        #[arg(long)]
        action_type: String,
        #[arg(long, default_value = "{}")]
        action_json: String,
    },
    #[command(aliases = ["set", "update"])]
    Edit {
        project: String,
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        trigger: Option<String>,
        #[arg(long)]
        condition_json: Option<String>,
        #[arg(long)]
        action_type: Option<String>,
        #[arg(long)]
        action_json: Option<String>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum ProjectTransitionCommand {
    #[command(alias = "list")]
    Ls { project: String },
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: String,
        #[arg(long, default_value = "")]
        name: String,
        #[arg(long, default_value = "{}")]
        conditions_json: String,
        #[arg(long, default_value = "{}")]
        validators_json: String,
        #[arg(long, default_value = "{}")]
        post_functions_json: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum ProjectMemberCommand {
    #[command(alias = "list")]
    Ls { project: String },
    #[command(aliases = ["create", "new"])]
    Add {
        project: String,
        principal: String,
        #[arg(long, default_value = "user")]
        kind: String,
        #[arg(long, default_value = "member")]
        role: String,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, sub: String },
}

#[derive(Debug, Subcommand)]
pub enum ProjectSlaCommand {
    #[command(alias = "list")]
    Ls { project: String },
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        name: String,
        #[arg(long, default_value = "")]
        match_dql: String,
        #[arg(long)]
        first_response_mins: Option<i64>,
        #[arg(long)]
        resolution_mins: Option<i64>,
        #[arg(long = "pause-category")]
        pause_categories: Vec<String>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, id: String },
}

#[derive(Debug, Subcommand)]
pub enum ProjectIntakeCommand {
    #[command(alias = "list")]
    Ls { project: String },
    #[command(aliases = ["get", "info", "view"])]
    Show { slug: String },
    #[command(aliases = ["add", "new"])]
    Create {
        project: String,
        slug: String,
        title: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value = "task")]
        default_kind: String,
        #[arg(long, default_value = "medium")]
        default_priority: String,
        #[arg(long, default_value = "[]")]
        fields_json: String,
        #[arg(long)]
        public: bool,
        #[arg(long)]
        no_require_auth: bool,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { project: String, id: String },
    /// Submit an intake form entry into triage
    Submit {
        slug: String,
        title: String,
        #[arg(long, default_value = "")]
        body: String,
        #[arg(long)]
        reporter_name: Option<String>,
        #[arg(long)]
        priority: Option<String>,
    },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: ProjectCommand) -> Result<()> {
    match cmd {
        ProjectCommand::Init {
            key,
            name,
            storage,
            provider,
            git_ref,
            dry_run,
        } => {
            let remote = detect_cwd_git_remote().ok_or_else(|| {
                anyhow::anyhow!("current directory is not a Git repository with an 'origin' remote")
            })?;
            let existing_list = api.api_json(Method::GET, &["projects"], &[], None).await?;
            let matched = existing_list.as_array().and_then(|arr| {
                arr.iter().find(|p| {
                    remotes_match(&remote, p["repo_url"].as_str(), p["repo_binding"].as_str())
                        || key.as_deref().is_some_and(|k| {
                            p["key"]
                                .as_str()
                                .is_some_and(|pk| pk.eq_ignore_ascii_case(k.trim()))
                        })
                })
            });

            if let Some(proj) = matched {
                let proj_key = proj["key"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("matched project missing key"))?
                    .to_owned();
                if !dry_run {
                    write_local_git_project(&proj_key)?;
                }
                let out = json!({
                    "action": "attached",
                    "dry_run": dry_run,
                    "project": proj,
                    "remote": remote,
                    "git_config_key": "desk.project",
                    "git_config_value": proj_key,
                });
                return emit_output(global, &out, |fmt| {
                    print_kv(
                        &[
                            (
                                "Action",
                                if dry_run {
                                    "attach (dry-run)".to_owned()
                                } else {
                                    "attached".to_owned()
                                },
                            ),
                            ("Key", proj_key.clone()),
                            ("Name", proj["name"].as_str().unwrap_or("-").to_owned()),
                            ("Remote", remote.clone()),
                            ("Git Config", format!("desk.project = {proj_key}")),
                        ],
                        fmt,
                    );
                });
            }

            let target_key = key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_uppercase)
                .unwrap_or_else(|| derive_project_key_from_remote(&remote));
            let target_name = name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| derive_project_name_from_remote(&remote));

            if dry_run {
                let out = json!({
                    "action": "create",
                    "dry_run": true,
                    "key": target_key,
                    "name": target_name,
                    "remote": remote,
                    "storage_mode": storage,
                    "git_provider": provider,
                    "git_ref": git_ref,
                });
                return emit_output(global, &out, |fmt| {
                    print_kv(
                        &[
                            ("Action", "create (dry-run)".to_owned()),
                            ("Key", target_key),
                            ("Name", target_name),
                            ("Remote", remote),
                            ("Storage", storage),
                        ],
                        fmt,
                    );
                });
            }

            let created = api
                .api_json(
                    Method::POST,
                    &["projects"],
                    &[],
                    Some(json!({
                        "key": target_key,
                        "name": target_name,
                        "git_provider": provider,
                        "repo_url": remote,
                        "storage_mode": storage,
                        "git_ref": git_ref,
                    })),
                )
                .await?;
            let created_key = created["key"].as_str().unwrap_or(&target_key).to_owned();
            write_local_git_project(&created_key)?;
            let out = json!({
                "action": "created",
                "dry_run": false,
                "project": created,
                "remote": remote,
                "git_config_key": "desk.project",
                "git_config_value": created_key,
            });
            emit_output(global, &out, |fmt| {
                print_kv(
                    &[
                        ("Action", "created".to_owned()),
                        ("Key", created_key.clone()),
                        (
                            "Name",
                            out["project"]["name"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Remote", remote),
                        (
                            "Storage",
                            out["project"]["storage_mode"]
                                .as_str()
                                .unwrap_or("local")
                                .to_owned(),
                        ),
                        ("Git Config", format!("desk.project = {created_key}")),
                    ],
                    fmt,
                );
            })
        }
        ProjectCommand::Ls { include_archived } => {
            let q = if include_archived {
                vec![("include_archived", "true")]
            } else {
                vec![]
            };
            let val = api.api_json(Method::GET, &["projects"], &q, None).await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["KEY", "NAME", "STORAGE", "PROVIDER", "REPO"]);
                if let Some(arr) = val.as_array() {
                    for p in arr {
                        t.row([
                            p["key"].as_str().unwrap_or("-"),
                            p["name"].as_str().unwrap_or("-"),
                            p["storage_mode"].as_str().unwrap_or("local"),
                            p["git_provider"].as_str().unwrap_or("-"),
                            p["repo_binding"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectCommand::Show { key } => {
            let val = api
                .api_json(Method::GET, &["projects", &key], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let p = &val["project"];
                print_kv(
                    &[
                        ("Key", p["key"].as_str().unwrap_or(&key).to_owned()),
                        ("Name", p["name"].as_str().unwrap_or("-").to_owned()),
                        ("ID", p["id"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Storage",
                            p["storage_mode"].as_str().unwrap_or("local").to_owned(),
                        ),
                        (
                            "Provider",
                            p["git_provider"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Repo", p["repo_binding"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Artifact Retention",
                            p["artifact_retention_days"]
                                .as_i64()
                                .map(|d| format!("{d}d"))
                                .unwrap_or_else(|| "forever".into()),
                        ),
                        (
                            "Checks Gate",
                            if p["require_checks_on_close"].as_i64().unwrap_or(1) != 0 {
                                "required".into()
                            } else {
                                "optional".into()
                            },
                        ),
                        (
                            "States",
                            val["states"]
                                .as_array()
                                .map(|a| a.len().to_string())
                                .unwrap_or_else(|| "0".into()),
                        ),
                        (
                            "Labels",
                            val["labels"]
                                .as_array()
                                .map(|a| a.len().to_string())
                                .unwrap_or_else(|| "0".into()),
                        ),
                        (
                            "Members",
                            val["members"]
                                .as_array()
                                .map(|a| a.len().to_string())
                                .unwrap_or_else(|| "0".into()),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ProjectCommand::Create {
            key,
            name,
            description,
            icon,
            color,
            visibility,
            repo,
            provider,
            git_account_id,
            storage,
            git_ref,
            artifact_retention_days,
            artifact_retention_forever,
            require_checks_on_close,
        } => {
            if let Some(d) = artifact_retention_days
                && d < 1
            {
                bail!("--artifact-retention-days must be >= 1");
            }
            let (repo_binding, repo_url) = if repo.contains("://") || repo.starts_with("git@") {
                (Value::Null, json!(repo))
            } else {
                (json!(repo), Value::Null)
            };
            let mut body = serde_json::Map::new();
            body.insert("key".into(), json!(key));
            body.insert("name".into(), json!(name));
            body.insert("description".into(), json!(description));
            body.insert("icon".into(), json!(icon));
            body.insert("color".into(), json!(color));
            body.insert("visibility".into(), json!(visibility));
            body.insert("git_provider".into(), json!(provider));
            body.insert("git_account_id".into(), json!(git_account_id));
            body.insert("repo_binding".into(), repo_binding);
            body.insert("repo_url".into(), repo_url);
            body.insert("storage_mode".into(), json!(storage));
            body.insert("git_ref".into(), json!(git_ref));
            if artifact_retention_forever {
                body.insert("artifact_retention_days".into(), Value::Null);
            } else if let Some(days) = artifact_retention_days {
                body.insert("artifact_retention_days".into(), json!(days));
            }
            if let Some(req) = require_checks_on_close {
                body.insert("require_checks_on_close".into(), json!(req));
            }
            let val = api
                .api_json(Method::POST, &["projects"], &[], Some(Value::Object(body)))
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Key", val["key"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Repo",
                            val["repo_binding"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "Storage",
                            val["storage_mode"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ProjectCommand::Edit {
            key,
            name,
            description,
            icon,
            color,
            visibility,
            repo,
            provider,
            git_account_id,
            storage,
            git_ref,
            enforce_transitions,
            artifact_retention_days,
            artifact_retention_forever,
            require_checks_on_close,
            archived,
        } => {
            if let Some(d) = artifact_retention_days
                && d < 1
            {
                bail!("--artifact-retention-days must be >= 1");
            }
            let mut body = serde_json::Map::new();
            if let Some(v) = name {
                body.insert("name".into(), json!(v));
            }
            if let Some(v) = description {
                body.insert("description".into(), json!(v));
            }
            if let Some(v) = icon {
                body.insert("icon".into(), json!(v));
            }
            if let Some(v) = color {
                body.insert("color".into(), json!(v));
            }
            if let Some(v) = visibility {
                body.insert("visibility".into(), json!(v));
            }
            if let Some(v) = provider {
                body.insert("git_provider".into(), json!(v));
            }
            if let Some(v) = git_account_id {
                body.insert(
                    "git_account_id".into(),
                    if v == "none" { Value::Null } else { json!(v) },
                );
            }
            if let Some(r) = repo {
                if r.contains("://") || r.starts_with("git@") {
                    body.insert("repo_url".into(), json!(r));
                } else {
                    body.insert("repo_binding".into(), json!(r));
                }
            }
            if let Some(v) = storage {
                body.insert("storage_mode".into(), json!(v));
            }
            if let Some(v) = git_ref {
                body.insert("git_ref".into(), json!(v));
            }
            if let Some(v) = enforce_transitions {
                body.insert("enforce_transitions".into(), json!(v));
            }
            if artifact_retention_forever {
                body.insert("artifact_retention_days".into(), Value::Null);
            } else if let Some(days) = artifact_retention_days {
                body.insert("artifact_retention_days".into(), json!(days));
            }
            if let Some(v) = require_checks_on_close {
                body.insert("require_checks_on_close".into(), json!(v));
            }
            if let Some(v) = archived {
                body.insert("archived".into(), json!(v));
            }
            let val = api
                .api_json(
                    Method::PATCH,
                    &["projects", &key],
                    &[],
                    Some(Value::Object(body)),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Key", val["key"].as_str().unwrap_or(&key).to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Storage",
                            val["storage_mode"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ProjectCommand::Rm { key } => {
            let val = api
                .api_json(Method::DELETE, &["projects", &key], &[], None)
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
        ProjectCommand::Repos {
            provider,
            account_id,
            query,
        } => {
            let mut params = vec![("provider", provider.as_str())];
            if let Some(ref a) = account_id {
                params.push(("account_id", a.as_str()));
            }
            if let Some(ref q) = query {
                params.push(("q", q.as_str()));
            }
            let val = api
                .api_json(
                    Method::GET,
                    &["integrations", "git", "repos"],
                    &params,
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["FULL_NAME", "PROVIDER", "CLONE_URL"]);
                if let Some(arr) = val["repos"].as_array() {
                    for r in arr {
                        t.row([
                            r["full_name"].as_str().unwrap_or("-"),
                            r["provider"].as_str().unwrap_or("veco"),
                            r["clone_url"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectCommand::Sync { key } => {
            let val = api
                .api_json(Method::POST, &["projects", &key, "git-sync"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        (
                            "Project",
                            val["project_key"].as_str().unwrap_or(&key).to_owned(),
                        ),
                        ("SHA", val["commit_sha"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Pushed",
                            val["pushed"]
                                .as_bool()
                                .map(|b| if b { "yes" } else { "no" })
                                .unwrap_or("-")
                                .to_owned(),
                        ),
                        (
                            "Exported",
                            val["exported_tickets"]
                                .as_u64()
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "0".into()),
                        ),
                        (
                            "Imported",
                            val["imported_tickets"]
                                .as_u64()
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "0".into()),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ProjectCommand::GitState { key } => {
            let val = api
                .api_json(Method::GET, &["projects", &key, "git-state"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        (
                            "Project",
                            val["project_key"].as_str().unwrap_or(&key).to_owned(),
                        ),
                        (
                            "Storage",
                            val["storage_mode"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Ref", val["git_ref"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Commit SHA",
                            val["commit_sha"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "Last Sync",
                            val["last_git_sync_at"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ProjectCommand::Dashboard { key } => {
            let val = api
                .api_json(Method::GET, &["projects", &key, "dashboard"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        (
                            "Project",
                            val["project"].as_str().unwrap_or(&key).to_owned(),
                        ),
                        ("SLA Breached", val["sla_breached"].to_string()),
                    ],
                    fmt,
                );
                if let Some(arr) = val["by_category"].as_array() {
                    let mut t = Table::new(&["CATEGORY", "COUNT"]);
                    for item in arr {
                        if let Some(pair) = item.as_array() {
                            t.row([
                                pair.first().and_then(Value::as_str).unwrap_or("-"),
                                &pair.get(1).map(ToString::to_string).unwrap_or_default(),
                            ]);
                        }
                    }
                    t.print(fmt);
                }
            })
        }
        ProjectCommand::Report {
            project,
            kind,
            cycle_id,
            days,
        } => {
            let days_str = days.map(|d| d.to_string());
            let mut params: Vec<(&str, &str)> = Vec::new();
            if let Some(ref c) = cycle_id {
                params.push(("cycle_id", c.as_str()));
            }
            if let Some(ref d) = days_str {
                params.push(("days", d.as_str()));
            }
            let val = api
                .api_json(
                    Method::GET,
                    &["projects", &project, "reports", &kind],
                    &params,
                    None,
                )
                .await?;
            emit_output(global, &val, |_| {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            })
        }
        ProjectCommand::Import {
            project,
            file,
            input_format,
        } => {
            let raw = std::fs::read_to_string(&file)
                .with_context(|| format!("reading import file {}", file.display()))?;
            let payload: Value = if input_format.eq_ignore_ascii_case("csv") {
                Value::String(raw)
            } else {
                serde_json::from_str(&raw).context("parsing import JSON")?
            };
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "import"],
                    &[],
                    Some(json!({ "format": input_format, "payload": payload })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Project", project.clone()),
                        ("Imported", val["imported_count"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        ProjectCommand::Export {
            project,
            export_format,
            out,
        } => {
            let raw = api
                .api_text(
                    Method::GET,
                    &["projects", &project, "export"],
                    &[("format", export_format.as_str())],
                    None,
                )
                .await?;
            if let Some(path) = out {
                std::fs::write(&path, &raw)
                    .with_context(|| format!("writing export to {}", path.display()))?;
                let meta = json!({
                    "project": project,
                    "format": export_format,
                    "path": path.display().to_string(),
                    "bytes": raw.len(),
                });
                return emit_output(global, &meta, |fmt| {
                    print_kv(
                        &[
                            ("Project", project),
                            ("Path", path.display().to_string()),
                            ("Bytes", raw.len().to_string()),
                        ],
                        fmt,
                    );
                });
            }
            if global.is_json() {
                let val: Value = serde_json::from_str(&raw)
                    .unwrap_or_else(|_| json!({ "format": export_format, "content": raw }));
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else if !global.quiet {
                print!("{raw}");
            }
            Ok(())
        }
        ProjectCommand::State(sub) => run_state(api, global, sub).await,
        ProjectCommand::Label(sub) => run_label(api, global, sub).await,
        ProjectCommand::Field(sub) => run_field(api, global, sub).await,
        ProjectCommand::Component(sub) => run_component(api, global, sub).await,
        ProjectCommand::Template(sub) => run_template(api, global, sub).await,
        ProjectCommand::Automation(sub) => run_automation(api, global, sub).await,
        ProjectCommand::Transition(sub) => run_transition(api, global, sub).await,
        ProjectCommand::Member(sub) => run_member(api, global, sub).await,
        ProjectCommand::Sla(sub) => run_sla(api, global, sub).await,
        ProjectCommand::Intake(sub) => run_intake(api, global, sub).await,
    }
}

async fn run_state(api: &ApiClient, global: &GlobalArgs, cmd: ProjectStateCommand) -> Result<()> {
    match cmd {
        ProjectStateCommand::Ls { project } => {
            let val = api
                .api_json(Method::GET, &["projects", &project, "states"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "SLUG", "CATEGORY", "POS", "WIP"]);
                if let Some(arr) = val.as_array() {
                    for s in arr {
                        t.row([
                            s["id"].as_str().unwrap_or("-"),
                            s["name"].as_str().unwrap_or("-"),
                            s["slug"].as_str().unwrap_or("-"),
                            s["category"].as_str().unwrap_or("-"),
                            &s["position"].to_string(),
                            &if s["wip_limit"].is_null() {
                                "-".into()
                            } else {
                                s["wip_limit"].to_string()
                            },
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectStateCommand::Create {
            project,
            name,
            category,
            color,
            position,
            wip_limit,
            default,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "states"],
                    &[],
                    Some(json!({
                        "name": name,
                        "category": category,
                        "color": color,
                        "position": position,
                        "wip_limit": wip_limit,
                        "is_default": default,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Slug", val["slug"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Category",
                            val["category"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ProjectStateCommand::Edit {
            project,
            id,
            name,
            category,
            color,
            position,
            wip_limit,
            clear_wip_limit,
            default,
        } => {
            let mut body = serde_json::Map::new();
            if let Some(v) = name {
                body.insert("name".into(), json!(v));
            }
            if let Some(v) = category {
                body.insert("category".into(), json!(v));
            }
            if let Some(v) = color {
                body.insert("color".into(), json!(v));
            }
            if let Some(v) = position {
                body.insert("position".into(), json!(v));
            }
            if clear_wip_limit {
                body.insert("wip_limit".into(), Value::Null);
            } else if let Some(v) = wip_limit {
                body.insert("wip_limit".into(), json!(v));
            }
            if let Some(v) = default {
                body.insert("is_default".into(), json!(v));
            }
            let val = api
                .api_json(
                    Method::PATCH,
                    &["projects", &project, "states", &id],
                    &[],
                    Some(Value::Object(body)),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or(&id).to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Category",
                            val["category"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ProjectStateCommand::Rm { project, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "states", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted state", id)], fmt);
            })
        }
    }
}

async fn run_label(api: &ApiClient, global: &GlobalArgs, cmd: ProjectLabelCommand) -> Result<()> {
    match cmd {
        ProjectLabelCommand::Ls { project } => {
            let val = api
                .api_json(Method::GET, &["projects", &project, "labels"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "COLOR", "DESCRIPTION"]);
                if let Some(arr) = val.as_array() {
                    for l in arr {
                        t.row([
                            l["id"].as_str().unwrap_or("-"),
                            l["name"].as_str().unwrap_or("-"),
                            l["color"].as_str().unwrap_or("-"),
                            l["description"].as_str().unwrap_or(""),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectLabelCommand::Create {
            project,
            name,
            color,
            description,
            global: is_global,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "labels"],
                    &[],
                    Some(json!({
                        "name": name,
                        "color": color,
                        "description": description,
                        "global": is_global,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Color", val["color"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        ProjectLabelCommand::Rm { project, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "labels", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted label", id)], fmt);
            })
        }
    }
}

async fn run_field(api: &ApiClient, global: &GlobalArgs, cmd: ProjectFieldCommand) -> Result<()> {
    match cmd {
        ProjectFieldCommand::Ls { project } => {
            let val = api
                .api_json(Method::GET, &["projects", &project, "fields"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "SLUG", "NAME", "TYPE", "REQUIRED"]);
                if let Some(arr) = val.as_array() {
                    for f in arr {
                        t.row([
                            f["id"].as_str().unwrap_or("-"),
                            f["slug"].as_str().unwrap_or("-"),
                            f["name"].as_str().unwrap_or("-"),
                            f["field_type"].as_str().unwrap_or("-"),
                            if f["required"].as_i64().unwrap_or(0) != 0 {
                                "yes"
                            } else {
                                "no"
                            },
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectFieldCommand::Create {
            project,
            name,
            field_type,
            options,
            required,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "fields"],
                    &[],
                    Some(json!({
                        "name": name,
                        "field_type": field_type,
                        "options": options,
                        "required": required,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Slug", val["slug"].as_str().unwrap_or("-").to_owned()),
                        ("Type", val["field_type"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        ProjectFieldCommand::Rm { project, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "fields", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted field", id)], fmt);
            })
        }
    }
}

async fn run_component(
    api: &ApiClient,
    global: &GlobalArgs,
    cmd: ProjectComponentCommand,
) -> Result<()> {
    match cmd {
        ProjectComponentCommand::Ls { project } => {
            let val = api
                .api_json(
                    Method::GET,
                    &["projects", &project, "components"],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "LEAD", "ASSIGNEE_MODE"]);
                if let Some(arr) = val.as_array() {
                    for c in arr {
                        t.row([
                            c["id"].as_str().unwrap_or("-"),
                            c["name"].as_str().unwrap_or("-"),
                            c["lead"].as_str().unwrap_or("-"),
                            c["default_assignee_mode"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectComponentCommand::Create {
            project,
            name,
            description,
            lead,
            mode,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "components"],
                    &[],
                    Some(json!({
                        "name": name,
                        "description": description,
                        "lead": lead,
                        "default_assignee_mode": mode,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Lead", val["lead"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        ProjectComponentCommand::Rm { project, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "components", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted component", id)], fmt);
            })
        }
    }
}

async fn run_template(
    api: &ApiClient,
    global: &GlobalArgs,
    cmd: ProjectTemplateCommand,
) -> Result<()> {
    match cmd {
        ProjectTemplateCommand::Ls { project } => {
            let val = api
                .api_json(Method::GET, &["projects", &project, "templates"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "KIND", "PRIORITY", "PREFIX"]);
                if let Some(arr) = val.as_array() {
                    for tpl in arr {
                        t.row([
                            tpl["id"].as_str().unwrap_or("-"),
                            tpl["name"].as_str().unwrap_or("-"),
                            tpl["kind"].as_str().unwrap_or("-"),
                            tpl["priority"].as_str().unwrap_or("-"),
                            tpl["title_prefix"].as_str().unwrap_or(""),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectTemplateCommand::Create {
            project,
            name,
            kind,
            priority,
            title_prefix,
            body,
            labels,
            checklist,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "templates"],
                    &[],
                    Some(json!({
                        "name": name,
                        "kind": kind,
                        "priority": priority,
                        "title_prefix": title_prefix,
                        "body_md": body,
                        "labels": labels,
                        "checklist": checklist,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Kind", val["kind"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        ProjectTemplateCommand::Rm { project, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "templates", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted template", id)], fmt);
            })
        }
    }
}

async fn run_automation(
    api: &ApiClient,
    global: &GlobalArgs,
    cmd: ProjectAutomationCommand,
) -> Result<()> {
    match cmd {
        ProjectAutomationCommand::Ls { project } => {
            let val = api
                .api_json(
                    Method::GET,
                    &["projects", &project, "automations"],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "ENABLED", "TRIGGER", "ACTION"]);
                if let Some(arr) = val.as_array() {
                    for r in arr {
                        t.row([
                            r["id"].as_str().unwrap_or("-"),
                            r["name"].as_str().unwrap_or("-"),
                            if r["enabled"].as_i64().unwrap_or(0) != 0 {
                                "yes"
                            } else {
                                "no"
                            },
                            r["trigger_event"].as_str().unwrap_or("-"),
                            r["action_type"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectAutomationCommand::Create {
            project,
            name,
            trigger,
            condition_json,
            action_type,
            action_json,
        } => {
            let condition: Value =
                serde_json::from_str(&condition_json).context("parsing --condition-json")?;
            let action: Value =
                serde_json::from_str(&action_json).context("parsing --action-json")?;
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "automations"],
                    &[],
                    Some(json!({
                        "name": name,
                        "trigger_event": trigger,
                        "condition": condition,
                        "action_type": action_type,
                        "action": action,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Trigger",
                            val["trigger_event"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ProjectAutomationCommand::Edit {
            project,
            id,
            name,
            enabled,
            trigger,
            condition_json,
            action_type,
            action_json,
        } => {
            let mut body = serde_json::Map::new();
            if let Some(v) = name {
                body.insert("name".into(), json!(v));
            }
            if let Some(v) = enabled {
                body.insert("enabled".into(), json!(v));
            }
            if let Some(v) = trigger {
                body.insert("trigger_event".into(), json!(v));
            }
            if let Some(raw) = condition_json {
                body.insert(
                    "condition".into(),
                    serde_json::from_str(&raw).context("parsing --condition-json")?,
                );
            }
            if let Some(v) = action_type {
                body.insert("action_type".into(), json!(v));
            }
            if let Some(raw) = action_json {
                body.insert(
                    "action".into(),
                    serde_json::from_str(&raw).context("parsing --action-json")?,
                );
            }
            let val = api
                .api_json(
                    Method::PATCH,
                    &["projects", &project, "automations", &id],
                    &[],
                    Some(Value::Object(body)),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or(&id).to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Enabled",
                            (val["enabled"].as_i64().unwrap_or(0) != 0).to_string(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ProjectAutomationCommand::Rm { project, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "automations", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted automation", id)], fmt);
            })
        }
    }
}

async fn run_transition(
    api: &ApiClient,
    global: &GlobalArgs,
    cmd: ProjectTransitionCommand,
) -> Result<()> {
    match cmd {
        ProjectTransitionCommand::Ls { project } => {
            let val = api
                .api_json(
                    Method::GET,
                    &["projects", &project, "transitions"],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "FROM", "TO"]);
                if let Some(arr) = val.as_array() {
                    for tr in arr {
                        t.row([
                            tr["id"].as_str().unwrap_or("-"),
                            tr["name"].as_str().unwrap_or("-"),
                            tr["from_state_id"].as_str().unwrap_or("*"),
                            tr["to_state_id"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectTransitionCommand::Create {
            project,
            from,
            to,
            name,
            conditions_json,
            validators_json,
            post_functions_json,
        } => {
            let conditions: Value =
                serde_json::from_str(&conditions_json).context("parsing --conditions-json")?;
            let validators: Value =
                serde_json::from_str(&validators_json).context("parsing --validators-json")?;
            let post_functions: Value = serde_json::from_str(&post_functions_json)
                .context("parsing --post-functions-json")?;
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "transitions"],
                    &[],
                    Some(json!({
                        "from_state_id": from,
                        "to_state_id": to,
                        "name": name,
                        "conditions": conditions,
                        "validators": validators,
                        "post_functions": post_functions,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("To", val["to_state_id"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        ProjectTransitionCommand::Rm { project, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "transitions", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted transition", id)], fmt);
            })
        }
    }
}

async fn run_member(api: &ApiClient, global: &GlobalArgs, cmd: ProjectMemberCommand) -> Result<()> {
    match cmd {
        ProjectMemberCommand::Ls { project } => {
            let val = api
                .api_json(Method::GET, &["projects", &project, "members"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["PRINCIPAL", "KIND", "ROLE", "CREATED_AT"]);
                if let Some(arr) = val.as_array() {
                    for m in arr {
                        t.row([
                            m["principal"].as_str().unwrap_or("-"),
                            m["principal_kind"].as_str().unwrap_or("user"),
                            m["role"].as_str().unwrap_or("-"),
                            m["created_at"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectMemberCommand::Add {
            project,
            principal,
            kind,
            role,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "members"],
                    &[],
                    Some(json!({
                        "principal": principal,
                        "principal_kind": kind,
                        "role": role,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        (
                            "Principal",
                            val["principal"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "Kind",
                            val["principal_kind"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Role", val["role"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        ProjectMemberCommand::Rm { project, sub } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "members", &sub],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Removed member", sub)], fmt);
            })
        }
    }
}

async fn run_sla(api: &ApiClient, global: &GlobalArgs, cmd: ProjectSlaCommand) -> Result<()> {
    match cmd {
        ProjectSlaCommand::Ls { project } => {
            let val = api
                .api_json(
                    Method::GET,
                    &["projects", &project, "sla-policies"],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "MATCH_DQL", "FIRST_RESP_M", "RESOLVE_M"]);
                if let Some(arr) = val.as_array() {
                    for s in arr {
                        t.row([
                            s["id"].as_str().unwrap_or("-"),
                            s["name"].as_str().unwrap_or("-"),
                            s["match_dql"].as_str().unwrap_or("*"),
                            &if s["first_response_mins"].is_null() {
                                "-".into()
                            } else {
                                s["first_response_mins"].to_string()
                            },
                            &if s["resolution_mins"].is_null() {
                                "-".into()
                            } else {
                                s["resolution_mins"].to_string()
                            },
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectSlaCommand::Create {
            project,
            name,
            match_dql,
            first_response_mins,
            resolution_mins,
            pause_categories,
        } => {
            let mut body = json!({
                "name": name,
                "match_dql": match_dql,
                "first_response_mins": first_response_mins,
                "resolution_mins": resolution_mins,
            });
            if !pause_categories.is_empty() {
                body["pause_categories"] = json!(pause_categories);
            }
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "sla-policies"],
                    &[],
                    Some(body),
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
        ProjectSlaCommand::Rm { project, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "sla-policies", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted SLA policy", id)], fmt);
            })
        }
    }
}

async fn run_intake(api: &ApiClient, global: &GlobalArgs, cmd: ProjectIntakeCommand) -> Result<()> {
    match cmd {
        ProjectIntakeCommand::Ls { project } => {
            let val = api
                .api_json(
                    Method::GET,
                    &["projects", &project, "intake-forms"],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "SLUG", "TITLE", "PUBLIC", "AUTH"]);
                if let Some(arr) = val.as_array() {
                    for f in arr {
                        t.row([
                            f["id"].as_str().unwrap_or("-"),
                            f["slug"].as_str().unwrap_or("-"),
                            f["title"].as_str().unwrap_or("-"),
                            if f["public_enabled"].as_i64().unwrap_or(0) != 0 {
                                "yes"
                            } else {
                                "no"
                            },
                            if f["require_auth"].as_i64().unwrap_or(0) != 0 {
                                "required"
                            } else {
                                "optional"
                            },
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ProjectIntakeCommand::Show { slug } => {
            let val = api
                .api_json(Method::GET, &["intake", &slug], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Slug", val["slug"].as_str().unwrap_or(&slug).to_owned()),
                        ("Title", val["title"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Kind",
                            val["default_kind"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ProjectIntakeCommand::Create {
            project,
            slug,
            title,
            description,
            default_kind,
            default_priority,
            fields_json,
            public,
            no_require_auth,
        } => {
            let fields: Value =
                serde_json::from_str(&fields_json).context("parsing --fields-json")?;
            let val = api
                .api_json(
                    Method::POST,
                    &["projects", &project, "intake-forms"],
                    &[],
                    Some(json!({
                        "slug": slug,
                        "title": title,
                        "description": description,
                        "default_kind": default_kind,
                        "default_priority": default_priority,
                        "fields": fields,
                        "public_enabled": public,
                        "require_auth": !no_require_auth,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Slug", val["slug"].as_str().unwrap_or("-").to_owned()),
                        ("Title", val["title"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
        ProjectIntakeCommand::Rm { project, id } => {
            let val = api
                .api_json(
                    Method::DELETE,
                    &["projects", &project, "intake-forms", &id],
                    &[],
                    None,
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(&[("Deleted intake form", id)], fmt);
            })
        }
        ProjectIntakeCommand::Submit {
            slug,
            title,
            body,
            reporter_name,
            priority,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["intake", &slug],
                    &[],
                    Some(json!({
                        "title": title,
                        "description_md": body,
                        "reporter_name": reporter_name,
                        "priority": priority,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        (
                            "Ticket",
                            val["ticket_key"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("State", val["state"].as_str().unwrap_or("-").to_owned()),
                    ],
                    fmt,
                );
            })
        }
    }
}
