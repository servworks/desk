use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use reqwest::Method;
use serde_json::json;

use crate::client::http::ApiClient;

#[derive(Debug, Subcommand)]
pub enum IntegrationCommand {
    /// Manage saved Git forge accounts
    #[command(name = "git-account", subcommand)]
    GitAccount(GitAccountCommand),
    /// Show the server default SSH deploy public key
    #[command(name = "git-ssh-key")]
    GitSshKey,
    /// Manage outbound webhooks
    #[command(subcommand)]
    Webhook(WebhookCommand),
    /// Import/link a veco Radicle issue into a Desk project
    #[command(name = "veco-import")]
    VecoImport {
        project: String,
        repo: String,
        issue_id: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long = "veco-url", value_name = "URL")]
        veco_url: Option<String>,
    },
    /// Query Bank release versions for milestone linking
    #[command(name = "bank-versions")]
    BankVersions {
        #[arg(long)]
        cache: String,
        #[arg(long)]
        repo: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum GitAccountCommand {
    #[command(alias = "list")]
    Ls,
    #[command(aliases = ["create", "new"])]
    Add {
        name: String,
        #[arg(long, default_value = "veco")]
        provider: String,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long, default_value = "")]
        auth_mode: String,
        #[arg(long = "api-token", default_value = "")]
        api_token: String,
        #[arg(long)]
        ssh_key_file: Option<PathBuf>,
        #[arg(long)]
        generate_ssh_key: bool,
        #[arg(long)]
        ssh_port: Option<u16>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: String },
    /// Test connectivity for a saved Git account
    Test { id: String },
}

#[derive(Debug, Subcommand)]
pub enum WebhookCommand {
    #[command(alias = "list")]
    Ls,
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(value_name = "URL")]
        target_url: String,
        #[arg(short = 'p', long)]
        project: Option<String>,
        #[arg(long, default_value = "")]
        secret: String,
        #[arg(long = "event")]
        events: Vec<String>,
    },
    #[command(aliases = ["delete", "remove"])]
    Rm { id: String },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: IntegrationCommand) -> Result<()> {
    match cmd {
        IntegrationCommand::GitAccount(sub) => match sub {
            GitAccountCommand::Ls => {
                let val = api
                    .api_json(Method::GET, &["integrations", "git", "accounts"], &[], None)
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "NAME", "PROVIDER", "AUTH", "BASE_URL"]);
                    if let Some(arr) = val.as_array() {
                        for a in arr {
                            t.row([
                                a["id"].as_str().unwrap_or("-"),
                                a["name"].as_str().unwrap_or("-"),
                                a["provider"].as_str().unwrap_or("-"),
                                a["auth_mode"].as_str().unwrap_or("-"),
                                a["base_url"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            GitAccountCommand::Add {
                name,
                provider,
                base_url,
                username,
                auth_mode,
                api_token,
                ssh_key_file,
                generate_ssh_key,
                ssh_port,
            } => {
                let ssh_private_key = match ssh_key_file {
                    Some(p) => std::fs::read_to_string(&p)
                        .with_context(|| format!("reading SSH key {}", p.display()))?,
                    None => String::new(),
                };
                let val = api
                    .api_json(
                        Method::POST,
                        &["integrations", "git", "accounts"],
                        &[],
                        Some(json!({
                            "name": name,
                            "provider": provider,
                            "base_url": base_url,
                            "username": username,
                            "auth_mode": auth_mode,
                            "token": api_token,
                            "ssh_private_key": ssh_private_key,
                            "generate_ssh_key": generate_ssh_key,
                            "ssh_port": ssh_port,
                        })),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Provider",
                                val["provider"].as_str().unwrap_or("-").to_owned(),
                            ),
                            ("Auth", val["auth_mode"].as_str().unwrap_or("-").to_owned()),
                            (
                                "SSH Pubkey",
                                val["ssh_public_key"].as_str().unwrap_or("-").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            GitAccountCommand::Rm { id } => {
                let val = api
                    .api_json(
                        Method::DELETE,
                        &["integrations", "git", "accounts", &id],
                        &[],
                        None,
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted git account", id)], fmt);
                })
            }
            GitAccountCommand::Test { id } => {
                let val = api
                    .api_json(
                        Method::POST,
                        &["integrations", "git", "accounts", &id, "test"],
                        &[],
                        Some(json!({})),
                    )
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("OK", val["ok"].to_string()),
                            (
                                "Provider",
                                val["provider"].as_str().unwrap_or("-").to_owned(),
                            ),
                            ("Repos", val["repo_count"].to_string()),
                            ("SSH OK", val["ssh_ok"].to_string()),
                        ],
                        fmt,
                    );
                })
            }
        },
        IntegrationCommand::GitSshKey => {
            let val = api
                .api_json(Method::GET, &["integrations", "git", "ssh-key"], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Configured", val["configured"].to_string()),
                        (
                            "Fingerprint",
                            val["fingerprint"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "Public key",
                            val["public_key"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        IntegrationCommand::Webhook(sub) => match sub {
            WebhookCommand::Ls => {
                let val = api
                    .api_json(Method::GET, &["webhooks", "outbound"], &[], None)
                    .await?;
                emit_output(global, &val, |fmt| {
                    let mut t = Table::new(&["ID", "URL", "EVENTS", "ENABLED"]);
                    if let Some(arr) = val.as_array() {
                        for w in arr {
                            t.row([
                                w["id"].as_str().unwrap_or("-"),
                                w["url"].as_str().unwrap_or("-"),
                                w["events_json"].as_str().unwrap_or("[\"*\"]"),
                                if w["enabled"].as_i64().unwrap_or(0) != 0 {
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
            WebhookCommand::Create {
                target_url,
                project,
                secret,
                events,
            } => {
                let mut body = json!({
                    "project_key": project,
                    "url": target_url,
                    "secret": secret,
                });
                if !events.is_empty() {
                    body["events"] = json!(events);
                }
                let val = api
                    .api_json(Method::POST, &["webhooks", "outbound"], &[], Some(body))
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                            ("URL", val["url"].as_str().unwrap_or("-").to_owned()),
                        ],
                        fmt,
                    );
                })
            }
            WebhookCommand::Rm { id } => {
                let val = api
                    .api_json(Method::DELETE, &["webhooks", "outbound", &id], &[], None)
                    .await?;
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Deleted webhook", id)], fmt);
                })
            }
        },
        IntegrationCommand::VecoImport {
            project,
            repo,
            issue_id,
            title,
            body,
            veco_url,
        } => {
            let val = api
                .api_json(
                    Method::POST,
                    &["integrations", "veco", "import-issue"],
                    &[],
                    Some(json!({
                        "project": project,
                        "repo": repo,
                        "issue_id": issue_id,
                        "title": title,
                        "description_md": body,
                        "url": veco_url,
                    })),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[(
                        "Ticket",
                        val["ticket_key"].as_str().unwrap_or("-").to_owned(),
                    )],
                    fmt,
                );
            })
        }
        IntegrationCommand::BankVersions { cache, repo } => {
            let val = api
                .api_json(
                    Method::GET,
                    &["integrations", "bank", "versions"],
                    &[("cache", cache.as_str()), ("repo", repo.as_str())],
                    None,
                )
                .await?;
            emit_output(global, &val, |_| {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            })
        }
    }
}
