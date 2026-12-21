use std::io::Read;

use anyhow::{Context, Result};
use clap::Subcommand;
use oath::{
    claims::ServworksClaims,
    cli::{GlobalArgs, Table, emit_output, print_kv},
};
use reqwest::Method;
use serde_json::json;

use crate::client::http::ApiClient;

#[derive(Debug, Subcommand)]
pub enum SshKeyCommand {
    /// List registered SSH keys
    #[command(alias = "list")]
    Ls {
        #[arg(long)]
        all: bool,
    },
    /// Register an OpenSSH public key for `desk auth login --ssh`
    #[command(aliases = ["create", "new"])]
    Add {
        name: String,
        /// Path to public key file, or `-` to read from stdin
        pubkey_path: String,
        /// Scope SSH key audiences (must be subset of caller audiences for non-admins)
        #[arg(long = "aud")]
        audiences: Vec<String>,
        /// Scope SSH key claims as ServworksClaims JSON
        #[arg(long)]
        claims_json: Option<String>,
    },
    /// Revoke a registered SSH key by ID
    #[command(aliases = ["revoke", "delete", "remove"])]
    Rm { id: String },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: SshKeyCommand) -> Result<()> {
    match cmd {
        SshKeyCommand::Ls { all } => {
            let query = if all { vec![("all", "true")] } else { vec![] };
            let resp = api
                .api_json(Method::GET, &["auth", "ssh-keys"], &query, None)
                .await?;
            emit_output(global, &resp, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "SUBJECT", "FINGERPRINT", "LAST_USED"]);
                if let Some(arr) = resp.as_array() {
                    for row in arr {
                        t.row([
                            row["id"].as_str().unwrap_or("-"),
                            row["name"].as_str().unwrap_or("-"),
                            row["subject"].as_str().unwrap_or("-"),
                            row["fingerprint"].as_str().unwrap_or("-"),
                            row["last_used_at"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        SshKeyCommand::Add {
            name,
            pubkey_path,
            audiences,
            claims_json,
        } => {
            let public_key = if pubkey_path == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else {
                std::fs::read_to_string(&pubkey_path)
                    .with_context(|| format!("reading public key {pubkey_path:?}"))?
            };
            let mut body = json!({
                "name": name,
                "public_key": public_key.trim(),
            });
            if !audiences.is_empty() {
                body["audiences"] = json!(audiences);
            }
            if let Some(raw) = claims_json {
                let parsed: ServworksClaims =
                    serde_json::from_str(&raw).context("parsing --claims-json")?;
                body["claims"] = serde_json::to_value(parsed)?;
            }
            let resp = api
                .api_json(Method::POST, &["auth", "ssh-keys"], &[], Some(body))
                .await?;
            emit_output(global, &resp, |fmt| {
                print_kv(
                    &[
                        ("ID", resp["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", resp["name"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Subject",
                            resp["subject"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "Fingerprint",
                            resp["fingerprint"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        SshKeyCommand::Rm { id } => {
            let resp = api
                .api_json(Method::DELETE, &["auth", "ssh-keys", &id], &[], None)
                .await?;
            let out = if resp.is_null() {
                json!({ "deleted": id })
            } else {
                resp
            };
            emit_output(global, &out, |fmt| {
                print_kv(
                    &[(
                        "Deleted SSH key",
                        out["deleted"]
                            .as_str()
                            .or_else(|| out.as_str())
                            .unwrap_or(&id)
                            .to_owned(),
                    )],
                    fmt,
                );
            })
        }
    }
}
