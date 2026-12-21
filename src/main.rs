use std::{path::PathBuf, process::ExitCode};

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use oath::cli::{
    AuthLoginArgs, AuthLogoutArgs, GlobalArgs, emit_output, exit_code_for_error, print_completions,
    print_kv, run_standard_login, run_standard_logout,
};
use serde_json::json;

use desk::{
    auth::SSH_NAMESPACE,
    client::{
        config::APP,
        http::ApiClient,
        integration::{self, IntegrationCommand},
        login::{self, AuthCommand},
        plan::{self, PlanCommand},
        project::{self, ProjectCommand},
        ticket::{self, TicketCommand},
        workspace::{self, WorkspaceCommand},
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
    propagate_version = true,
    about = "Servworks project management, ticketing, cycles, and roadmaps server & CLI"
)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ServeMode {
    Monolithic,
    #[value(name = "check-config")]
    CheckConfig,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the desk HTTP/TLS server
    Serve {
        #[arg(long, value_enum, default_value_t = ServeMode::Monolithic)]
        mode: ServeMode,
    },
    /// Server-side administration commands
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Authentication, profiles, tokens, SSH keys, and secret migration
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// Manage projects, workflows, fields, templates, automations, and reports
    Project {
        #[command(subcommand)]
        command: ProjectCommand,
    },
    /// Manage tickets, triage, comments, checklists, links, attachments, and worklogs
    Ticket {
        #[command(subcommand)]
        command: TicketCommand,
    },
    /// Manage cycles and milestones
    Plan {
        #[command(subcommand)]
        command: PlanCommand,
    },
    /// Manage inbox notifications, saved views, dashboards, and live events
    Workspace {
        #[command(subcommand)]
        command: WorkspaceCommand,
    },
    /// Manage Git accounts, outbound webhooks, and sibling integrations
    Integration {
        #[command(subcommand)]
        command: IntegrationCommand,
    },
    /// System health, OpenAPI schema, and shell completions
    System {
        #[command(subcommand)]
        command: SystemCommand,
    },
    #[command(hide = true)]
    Login(AuthLoginArgs),
    #[command(hide = true)]
    Logout(AuthLogoutArgs),
    #[command(hide = true)]
    Whoami,
    #[command(name = "gen-completions", hide = true)]
    GenCompletions { shell: Shell },
}

#[derive(Debug, Subcommand)]
enum SystemCommand {
    /// Check server health (/healthz and /readyz)
    Health,
    /// Fetch OpenAPI 3.1 schema (/api/v1/schema)
    Schema,
    /// Generate shell completions
    Completions { shell: Shell },
}

async fn run(cli: Cli) -> Result<()> {
    if let Commands::GenCompletions { shell }
    | Commands::System {
        command: SystemCommand::Completions { shell },
    } = cli.command
    {
        print_completions::<Cli>("desk", shell);
        return Ok(());
    }

    if matches!(cli.command, Commands::Serve { .. }) {
        init_tracing();
    }

    let g = &cli.global;
    match cli.command {
        Commands::Serve { mode } => {
            let cfg_path = g
                .config
                .clone()
                .or_else(|| std::env::var_os("DESK_SERVER_CONFIG").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/etc/desk/server.toml"));
            run_serve(cfg_path, matches!(mode, ServeMode::CheckConfig)).await
        }
        Commands::Admin { command } => run_admin(g, command).await,
        Commands::Auth { command } => login::run_auth(g, command).await,
        Commands::Project { command } => {
            let api = ApiClient::from_global(g).await?;
            project::run(&api, g, command).await
        }
        Commands::Ticket { command } => {
            let api = ApiClient::from_global(g).await?;
            ticket::run(&api, g, command).await
        }
        Commands::Plan { command } => {
            let api = ApiClient::from_global(g).await?;
            plan::run(&api, g, command).await
        }
        Commands::Workspace { command } => {
            let api = ApiClient::from_global(g).await?;
            workspace::run(&api, g, command).await
        }
        Commands::Integration { command } => {
            let api = ApiClient::from_global(g).await?;
            integration::run(&api, g, command).await
        }
        Commands::System { command } => match command {
            SystemCommand::Health => {
                let api = ApiClient::from_global(g).await?;
                let health = api.raw_get_text("/healthz").await?.trim().to_owned();
                let ready = api
                    .raw_get_json("/readyz")
                    .await
                    .unwrap_or_else(|_| json!({ "status": "degraded" }));
                let out = json!({ "healthz": health, "readyz": ready });
                emit_output(g, &out, |fmt| {
                    print_kv(
                        &[
                            ("Health", health.clone()),
                            (
                                "Ready",
                                ready["status"].as_str().unwrap_or("unknown").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            SystemCommand::Schema => {
                let api = ApiClient::from_global(g).await?;
                let val = api
                    .api_json(reqwest::Method::GET, &["schema"], &[], None)
                    .await?;
                if !g.quiet {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                }
                Ok(())
            }
            SystemCommand::Completions { .. } => unreachable!(),
        },
        Commands::Login(args) => run_standard_login(APP, g, &args, SSH_NAMESPACE, false).await,
        Commands::Logout(args) => run_standard_logout(APP, g, &args).await,
        Commands::Whoami => {
            let api = ApiClient::from_global(g).await?;
            login::run_whoami(&api, g).await
        }
        Commands::GenCompletions { .. } => unreachable!(),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    oath::tls::install_pq_crypto_provider();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = exit_code_for_error(&err);
            eprintln!("error: {err:#}");
            ExitCode::from(code as u8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid_and_within_slot_budget() {
        let cmd = Cli::command();
        cmd.clone().debug_assert();
        let visible: Vec<&str> = cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .map(|s| s.get_name())
            .collect();
        assert_eq!(
            visible.len(),
            9,
            "desk visible top-level slots must be <= 9: {visible:?}"
        );
        for required in [
            "serve",
            "admin",
            "auth",
            "project",
            "ticket",
            "plan",
            "workspace",
            "integration",
            "system",
        ] {
            assert!(
                visible.contains(&required),
                "missing top-level slot {required:?} in {visible:?}"
            );
        }
        for hidden in ["login", "logout", "whoami", "gen-completions"] {
            let sub = cmd
                .get_subcommands()
                .find(|s| s.get_name() == hidden)
                .unwrap_or_else(|| panic!("missing hidden shortcut {hidden:?}"));
            assert!(sub.is_hide_set(), "shortcut {hidden:?} must be hidden");
        }
    }

    #[test]
    fn subcommand_url_flags_do_not_collide_with_global_url() {
        let cli1 = Cli::try_parse_from([
            "desk",
            "integration",
            "veco-import",
            "ENG",
            "servworks/desk",
            "issue-1",
            "--veco-url",
            "https://veco.example/issues/1",
        ])
        .unwrap();
        assert!(cli1.global.url.is_none());

        let cli2 = Cli::try_parse_from([
            "desk",
            "integration",
            "webhook",
            "create",
            "https://hooks.example/desk",
        ])
        .unwrap();
        assert!(cli2.global.url.is_none());

        let cli3 = Cli::try_parse_from([
            "desk",
            "ticket",
            "dev-link",
            "add",
            "ENG-1",
            "--provider",
            "github",
            "--kind",
            "pr",
            "--external-id",
            "42",
            "--link-url",
            "https://github.com/org/repo/pull/42",
        ])
        .unwrap();
        assert!(cli3.global.url.is_none());
    }
}
