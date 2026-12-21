use anyhow::Result;
use clap::Subcommand;
use oath::cli::{
    AuthLoginArgs, AuthLogoutArgs, AuthProfileCommand, GlobalArgs, emit_output, print_whoami_human,
    run_standard_login, run_standard_logout, run_standard_migrate_secrets, run_standard_profile,
    run_standard_status,
};
use reqwest::Method;

use crate::{
    auth::SSH_NAMESPACE,
    client::{
        config::APP,
        http::ApiClient,
        ssh_key::{self, SshKeyCommand},
        token::{self, TokenCommand},
    },
};

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Authenticate and store credentials in XDG state storage
    Login(AuthLoginArgs),
    /// Remove local credentials (and optionally revoke remotely or clear SSO)
    Logout(AuthLogoutArgs),
    /// Show the authenticated identity on the selected server
    Whoami,
    /// Show local auth status, credential backend, and server reachability
    Status,
    /// Manage named server profiles
    Profile {
        #[command(subcommand)]
        command: AuthProfileCommand,
    },
    /// Manage registered SSH keys for `desk auth login --ssh`
    #[command(name = "ssh-key")]
    SshKey {
        #[command(subcommand)]
        command: SshKeyCommand,
    },
    /// Manage Desk PQ JWT tokens via /api/v1/tokens
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Move legacy plaintext tokens out of ~/.config into XDG state storage
    #[command(name = "migrate-secrets")]
    MigrateSecrets,
}

pub async fn run_auth(global: &GlobalArgs, cmd: AuthCommand) -> Result<()> {
    match cmd {
        AuthCommand::Login(args) => {
            run_standard_login(APP, global, &args, SSH_NAMESPACE, false).await
        }
        AuthCommand::Logout(args) => run_standard_logout(APP, global, &args).await,
        AuthCommand::Whoami => {
            let api = ApiClient::from_global(global).await?;
            run_whoami(&api, global).await
        }
        AuthCommand::Status => run_standard_status(APP, global, "desk").await,
        AuthCommand::Profile { command } => run_standard_profile(APP, global, &command),
        AuthCommand::SshKey { command } => {
            let api = ApiClient::from_global(global).await?;
            ssh_key::run(&api, global, command).await
        }
        AuthCommand::Token { command } => {
            let api = ApiClient::from_global(global).await?;
            token::run(&api, global, command).await
        }
        AuthCommand::MigrateSecrets => run_standard_migrate_secrets(APP, global),
    }
}

pub async fn run_whoami(api: &ApiClient, global: &GlobalArgs) -> Result<()> {
    let val = api
        .api_json(Method::GET, &["auth", "whoami"], &[], None)
        .await?;
    emit_output(global, &val, |fmt| print_whoami_human(&val, fmt))
}
