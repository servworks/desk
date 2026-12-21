use std::time::Duration;

use anyhow::{Context, Result};
use clap::Subcommand;
use oath::{
    claims::ServworksClaims,
    cli::{GlobalArgs, Table, emit_output, print_kv},
    token::TokenAlg,
};
use reqwest::Method;
use serde_json::{Value, json};

use crate::client::http::ApiClient;

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// List recorded tokens
    #[command(alias = "list")]
    Ls,
    /// Show metadata for one token by JTI
    #[command(aliases = ["get", "info", "view"])]
    Show { jti: String },
    /// Create a scoped PQ JWT token
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        sub: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        admin: bool,
        #[arg(long)]
        create_project: bool,
        #[arg(long = "project")]
        projects: Vec<String>,
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
        #[arg(long)]
        alg: Option<TokenAlg>,
        #[arg(long = "aud")]
        audiences: Vec<String>,
        #[arg(long)]
        claims_json: Option<String>,
    },
    /// Rotate an existing token (mints replacement and revokes the old JTI)
    Rotate {
        jti: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
        #[arg(long)]
        alg: Option<TokenAlg>,
    },
    /// Revoke a token by JTI
    #[command(aliases = ["rm", "delete", "remove"])]
    Revoke { jti: String },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: TokenCommand) -> Result<()> {
    match cmd {
        TokenCommand::Ls => {
            let val = api.api_json(Method::GET, &["tokens"], &[], None).await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["JTI", "SUBJECT", "NAME", "ALG", "EXPIRES", "REVOKED"]);
                let arr = val
                    .get("tokens")
                    .and_then(Value::as_array)
                    .or_else(|| val.as_array());
                if let Some(rows) = arr {
                    for r in rows {
                        t.row([
                            r["jti"].as_str().unwrap_or("-"),
                            r["subject"].as_str().unwrap_or("-"),
                            r["name"].as_str().unwrap_or("-"),
                            r["alg"].as_str().unwrap_or("-"),
                            &r["expires_at"].to_string(),
                            if r["revoked_at"].is_null() {
                                "no"
                            } else {
                                "yes"
                            },
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        TokenCommand::Show { jti } => {
            let val = api
                .api_json(Method::GET, &["tokens", &jti], &[], None)
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Subject", val["subject"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", val["alg"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                        (
                            "Revoked",
                            if val["revoked_at"].is_null() {
                                "no".into()
                            } else {
                                val["revoked_at"].to_string()
                            },
                        ),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Create {
            sub,
            name,
            admin,
            create_project,
            projects,
            ttl,
            alg,
            audiences,
            claims_json,
        } => {
            let mut body = json!({});
            if let Some(s) = sub {
                body["sub"] = json!(s);
            }
            if let Some(n) = name {
                body["name"] = json!(n);
            }
            if admin {
                body["admin"] = json!(true);
            }
            if create_project {
                body["create_project"] = json!(true);
            }
            if !projects.is_empty() {
                body["projects"] = json!(projects);
            }
            if let Some(d) = ttl {
                body["ttl_seconds"] = json!(d.as_secs());
            }
            if let Some(a) = alg {
                body["alg"] = json!(a.as_str());
            }
            if !audiences.is_empty() {
                body["audiences"] = json!(audiences);
            }
            if let Some(raw) = claims_json {
                let parsed: ServworksClaims =
                    serde_json::from_str(&raw).context("parsing --claims-json")?;
                body["claims"] = serde_json::to_value(parsed)?;
            }
            let val = api
                .api_json(Method::POST, &["tokens"], &[], Some(body))
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Token", val["token"].as_str().unwrap_or("-").to_owned()),
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Subject", val["sub"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", val["alg"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Rotate {
            jti,
            name,
            ttl,
            alg,
        } => {
            let mut body = json!({});
            if let Some(n) = name {
                body["name"] = json!(n);
            }
            if let Some(d) = ttl {
                body["ttl_seconds"] = json!(d.as_secs());
            }
            if let Some(a) = alg {
                body["alg"] = json!(a.as_str());
            }
            let val = api
                .api_json(Method::POST, &["tokens", &jti, "rotate"], &[], Some(body))
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Token", val["token"].as_str().unwrap_or("-").to_owned()),
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Rotated from",
                            val["rotated_from"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Subject", val["sub"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Revoke { jti } => {
            let val = api
                .api_json(Method::DELETE, &["tokens", &jti], &[], None)
                .await?;
            let out = if val.is_null() {
                json!({ "revoked": jti })
            } else {
                val
            };
            emit_output(global, &out, |fmt| {
                print_kv(
                    &[(
                        "Revoked",
                        out["revoked"].as_str().unwrap_or(&jti).to_owned(),
                    )],
                    fmt,
                );
            })
        }
    }
}
