use std::path::PathBuf;

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use reqwest::Method;
use url::Url;

use desk::{
    client::{
        commands::{
            ApiCommand, ComponentCommand, CycleCommand, MilestoneCommand, ProjectCommand,
            TicketCommand, WorklogCommand, run_attach, run_attachments, run_clone, run_comment,
            run_component, run_cycle, run_edit_ticket, run_export, run_import, run_link,
            run_list_tickets, run_milestone, run_move_project, run_move_ticket, run_new_ticket,
            run_project, run_report, run_start_ticket, run_view_ticket, run_watch, run_worklog,
        },
        config::default_config_path,
        http::{ApiClient, print_json},
        login::{LoginArgs, run_login, run_use, run_whoami},
        ssh_key::{SshKeyCommand, run as run_ssh_key},
    },
    observability::init_tracing,
    server::{
        admin::{AdminCommand, run_admin},
        run_serve,
    },
};

#[derive(Debug, Parser)]
#[command(
    name = "desk",
    version,
    about = "Servworks project management, ticketing, cycles, and roadmaps server & CLI"
)]
struct Cli {
    /// Output machine-readable JSON
    #[arg(long, global = true)]
    json: bool,
    /// Override server profile name
    #[arg(long, global = true)]
    server: Option<String>,
    /// Override client config path
    #[arg(long, global = true)]
    client_config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the desk HTTP/TLS server
    Serve {
        #[arg(short = 'f', long = "config", default_value = "/etc/desk/server.toml")]
        config: PathBuf,
        #[arg(long, default_value = "monolithic")]
        mode: String,
    },
    /// Server-side administration commands
    Admin {
        #[arg(short = 'f', long = "config")]
        config: Option<PathBuf>,
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Authenticate and store a server profile
    Login {
        name: String,
        url: Url,
        token: Option<String>,
        #[arg(long)]
        web: bool,
        #[arg(long)]
        ssh: bool,
        #[arg(short = 'i', long)]
        identity: Option<PathBuf>,
        #[arg(long)]
        insecure_http: bool,
        #[arg(long)]
        issuer: Option<String>,
        #[arg(long)]
        set_default: bool,
    },
    /// Switch the default server profile
    Use { name: String },
    /// Show authenticated identity
    Whoami,
    /// Manage SSH keys for `desk login --ssh`
    #[command(subcommand)]
    SshKey(SshKeyCommand),
    /// Manage projects
    #[command(subcommand)]
    Project(ProjectCommand),
    /// List or search tickets using DQL
    Ls {
        #[arg(short, long)]
        project: Option<String>,
        #[arg(long)]
        mine: bool,
        query: Vec<String>,
    },
    /// Create a new ticket
    New {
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
        #[arg(long = "label")]
        labels: Vec<String>,
        #[arg(long)]
        body: Option<String>,
    },
    /// View a ticket
    View { key: String },
    /// Edit ticket fields
    Edit {
        key: String,
        #[arg(long)]
        title: Option<String>,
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
    },
    /// Move a ticket to a workflow state
    Move { key: String, state: String },
    /// Start working on a ticket (in-progress + assign @me + git/jj snippet)
    Start { key: String },
    /// Add a comment to a ticket
    Comment { key: String, text: String },
    /// Create a typed issue link
    Link {
        key: String,
        #[arg(long)]
        blocks: Option<String>,
        #[arg(long)]
        relates: Option<String>,
        #[arg(long)]
        duplicates: Option<String>,
    },
    /// Ticket subcommands (e.g. `desk ticket context PROJ-1`)
    #[command(subcommand)]
    Ticket(TicketCommand),
    /// Manage cycles / sprints
    #[command(subcommand)]
    Cycle(CycleCommand),
    /// Manage milestones & release changelogs
    #[command(subcommand)]
    Milestone(MilestoneCommand),
    /// List triage queue for a project
    Triage { project: String },
    /// Watch a ticket for notifications
    Watch { key: String },
    /// Stop watching a ticket
    Unwatch { key: String },
    /// Log or list time worked on a ticket
    #[command(subcommand)]
    Worklog(WorklogCommand),
    /// Manage project components
    #[command(subcommand)]
    Component(ComponentCommand),
    /// Clone an existing ticket
    Clone {
        key: String,
        #[arg(long)]
        subtasks: bool,
    },
    /// Move a ticket to another project (retains old-key redirect alias)
    MoveProject { key: String, target_project: String },
    /// Fetch agile report JSON (burndown|burnup|velocity|cfd|cycle-time|created-vs-resolved)
    Report { project: String, kind: String },
    /// Import tickets from Desk JSON, CSV, or Jira JSON
    Import {
        project: String,
        file: PathBuf,
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Export project tickets as CSV or JSON
    Export {
        project: String,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(short, long)]
        query: Option<String>,
    },
    /// Upload a file attachment to a ticket
    Attach { key: String, file: PathBuf },
    /// List attachments on a ticket
    Attachments { key: String },
    /// Inspect API schema
    #[command(subcommand)]
    Api(ApiCommand),
    /// Generate shell completions
    GenCompletions { shell: Shell },
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve { config, mode } => {
            let check = mode.eq_ignore_ascii_case("check-config");
            run_serve(config, check).await
        }
        Commands::Admin { config, command } => run_admin(config, command).await,
        Commands::GenCompletions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "desk", &mut std::io::stdout());
            Ok(())
        }
        Commands::Login {
            name,
            url,
            token,
            web,
            ssh,
            identity,
            insecure_http,
            issuer,
            set_default,
        } => {
            let cfg_path = match cli.client_config {
                Some(p) => p,
                None => default_config_path()?,
            };
            run_login(
                &cfg_path,
                LoginArgs {
                    name,
                    url,
                    token,
                    web,
                    ssh,
                    identity,
                    insecure_http,
                    issuer,
                    set_default,
                },
            )
            .await
        }
        Commands::Use { name } => {
            let cfg_path = match cli.client_config {
                Some(p) => p,
                None => default_config_path()?,
            };
            run_use(&cfg_path, &name)
        }
        other => {
            let cfg_path = match cli.client_config {
                Some(p) => p,
                None => default_config_path()?,
            };
            let api = ApiClient::from_env_or_config(&cfg_path, cli.server.as_deref())?;
            match other {
                Commands::Whoami => run_whoami(&api).await,
                Commands::SshKey(cmd) => run_ssh_key(&api, cmd).await,
                Commands::Project(cmd) => run_project(&api, cmd, cli.json).await,
                Commands::Ls {
                    project,
                    mine,
                    query,
                } => run_list_tickets(&api, project, mine, query, cli.json).await,
                Commands::New {
                    project,
                    title,
                    kind,
                    priority,
                    state,
                    assignee,
                    parent,
                    labels,
                    body,
                } => {
                    run_new_ticket(
                        &api, project, title, kind, priority, state, assignee, parent, labels,
                        body, cli.json,
                    )
                    .await
                }
                Commands::View { key } => run_view_ticket(&api, key, cli.json).await,
                Commands::Edit {
                    key,
                    title,
                    state,
                    priority,
                    assignee,
                    cycle,
                    milestone,
                } => {
                    run_edit_ticket(
                        &api, key, title, state, priority, assignee, cycle, milestone, cli.json,
                    )
                    .await
                }
                Commands::Move { key, state } => run_move_ticket(&api, key, state, cli.json).await,
                Commands::Start { key } => run_start_ticket(&api, key, cli.json).await,
                Commands::Comment { key, text } => run_comment(&api, key, text, cli.json).await,
                Commands::Link {
                    key,
                    blocks,
                    relates,
                    duplicates,
                } => run_link(&api, key, blocks, relates, duplicates, cli.json).await,
                Commands::Ticket(TicketCommand::Context { key }) => {
                    let val = api
                        .api_json(Method::GET, &["tickets", &key, "context"], &[], None)
                        .await?;
                    print_json(&val)
                }
                Commands::Cycle(cmd) => run_cycle(&api, cmd, cli.json).await,
                Commands::Milestone(cmd) => run_milestone(&api, cmd, cli.json).await,
                Commands::Triage { project } => {
                    let val = api
                        .api_json(Method::GET, &["projects", &project, "triage"], &[], None)
                        .await?;
                    print_json(&val)
                }
                Commands::Watch { key } => run_watch(&api, key, false).await,
                Commands::Unwatch { key } => run_watch(&api, key, true).await,
                Commands::Worklog(cmd) => run_worklog(&api, cmd, cli.json).await,
                Commands::Component(cmd) => run_component(&api, cmd, cli.json).await,
                Commands::Clone { key, subtasks } => run_clone(&api, key, subtasks).await,
                Commands::MoveProject {
                    key,
                    target_project,
                } => run_move_project(&api, key, target_project).await,
                Commands::Report { project, kind } => run_report(&api, project, kind).await,
                Commands::Import {
                    project,
                    file,
                    format,
                } => run_import(&api, project, file, format).await,
                Commands::Export {
                    project,
                    format,
                    query,
                } => run_export(&api, project, format, query).await,
                Commands::Attach { key, file } => run_attach(&api, key, file).await,
                Commands::Attachments { key } => run_attachments(&api, key).await,
                Commands::Api(ApiCommand::Schema) => {
                    let val = api.api_json(Method::GET, &["schema"], &[], None).await?;
                    print_json(&val)
                }
                _ => unreachable!(),
            }
        }
    }
}
