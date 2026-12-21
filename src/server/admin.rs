use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use oath::{
    claims::{DeskAccess, DeskProjectPermissions},
    cli::{GlobalArgs, Table, emit_output, print_kv},
    token::{
        TokenAlg, generate_hs512_key_b64, generate_mldsa65_keypair_b64, pubkey_path_for,
        write_secret_file,
    },
};
use serde_json::json;
use uuid::Uuid;

use crate::{
    client::config::APP,
    config::ServerConfig,
    db::{connect_sqlite, models::TokenRecord},
    domain::{
        git_store::{DEFAULT_GIT_REF, normalize_git_repo, validate_git_ref, validate_storage_mode},
        workflow::{DEFAULT_WORKFLOW_STATES, normalize_project_key},
    },
    server::state::{AppState, now_iso, revoke_token_cascade},
    storage::run_sqlite_backup,
};

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Manage signing keys and PQ JWT tokens
    #[command(subcommand)]
    Token(AdminTokenCommand),
    /// Manage projects directly against SQLite
    #[command(subcommand)]
    Project(AdminProjectCommand),
    /// Trigger an encrypted S3 backup snapshot (locally or via --remote)
    Backup {
        /// Trigger backup remotely via POST /api/v1/admin/backup
        #[arg(long)]
        remote: bool,
    },
    /// Run SQLite migrations and verify database health
    Migrate,
}

#[derive(Debug, Subcommand)]
pub enum AdminTokenCommand {
    /// Generate a fresh HS512 (64-byte) or ML-DSA-65 (32-byte seed) key file
    Keygen {
        #[arg(long, default_value = "hs512")]
        alg: String,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Mint a scoped Servworks PQ JWT token
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        sub: String,
        #[arg(long, default_value = "admin-cli")]
        name: String,
        #[arg(long)]
        admin: bool,
        #[arg(long)]
        project: Vec<String>,
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long)]
        alg: Option<String>,
    },
    /// List registered tokens in SQLite
    #[command(alias = "list")]
    Ls,
    /// Revoke a token by JTI
    #[command(aliases = ["rm", "delete", "remove"])]
    Revoke { jti: String },
}

#[derive(Debug, Subcommand)]
pub enum AdminProjectCommand {
    /// Create a Git-backed project directly in SQLite
    #[command(aliases = ["add", "new"])]
    Create {
        key: String,
        name: String,
        /// Required Git repository (`owner/repo` on Veco or full Git URL)
        #[arg(long)]
        repo: String,
        /// Git provider (`veco`, `github`, `gitlab`, `gitea`, `git`)
        #[arg(long)]
        provider: Option<String>,
        /// Ticket storage mode (`local` or `git`)
        #[arg(long, default_value = "local")]
        storage: String,
        /// Orphan Git ref when `--storage git` is enabled
        #[arg(long, default_value = DEFAULT_GIT_REF)]
        git_ref: String,
    },
    /// List projects
    #[command(alias = "list")]
    Ls,
}

pub async fn run_admin(global: &GlobalArgs, cmd: AdminCommand) -> Result<()> {
    if let AdminCommand::Token(AdminTokenCommand::Keygen { ref alg, ref out }) = cmd {
        return match alg.to_ascii_lowercase().as_str() {
            "hs512" => {
                let encoded = generate_hs512_key_b64();
                if let Some(path) = out {
                    write_secret_file(path, &encoded)
                        .with_context(|| format!("writing key file {}", path.display()))?;
                    let val = json!({
                        "alg": alg,
                        "path": path.display().to_string(),
                    });
                    emit_output(global, &val, |fmt| {
                        print_kv(
                            &[
                                ("Algorithm", alg.clone()),
                                ("Path", path.display().to_string()),
                            ],
                            fmt,
                        );
                    })
                } else {
                    let val = json!({ "alg": alg, "key": encoded });
                    emit_output(global, &val, |_| println!("{encoded}"))
                }
            }
            "mldsa65" | "ml-dsa-65" | "ml_dsa_65" => {
                let (seed, pk) = generate_mldsa65_keypair_b64();
                if let Some(path) = out {
                    write_secret_file(path, &seed)
                        .with_context(|| format!("writing key file {}", path.display()))?;
                    let pub_path = pubkey_path_for(path);
                    std::fs::write(&pub_path, format!("{pk}\n"))
                        .with_context(|| format!("writing pubkey {}", pub_path.display()))?;
                    let val = json!({
                        "alg": alg,
                        "path": path.display().to_string(),
                        "secret_path": path.display().to_string(),
                        "pubkey_path": pub_path.display().to_string(),
                        "public_key": pk,
                    });
                    emit_output(global, &val, |fmt| {
                        print_kv(
                            &[
                                ("Algorithm", alg.clone()),
                                ("Secret", path.display().to_string()),
                                ("Pubkey", pub_path.display().to_string()),
                            ],
                            fmt,
                        );
                    })
                } else {
                    let val = json!({ "alg": alg, "key": seed, "public_key": pk });
                    emit_output(global, &val, |fmt| {
                        print_kv(
                            &[
                                ("Algorithm", alg.clone()),
                                ("Key", seed.clone()),
                                ("Public key", pk.clone()),
                            ],
                            fmt,
                        );
                    })
                }
            }
            other => bail!("unsupported keygen alg {other:?} (expected hs512 or mldsa65)"),
        };
    }

    if let AdminCommand::Backup { remote: true } = cmd {
        let api = global.api_client(APP, "desk").await?;
        let val = api.post_json("/api/v1/admin/backup", &json!({})).await?;
        return emit_output(global, &val, |fmt| {
            print_kv(
                &[(
                    "Backup key",
                    val["backup_key"].as_str().unwrap_or("-").to_owned(),
                )],
                fmt,
            );
        });
    }

    let cfg_path = global
        .config
        .clone()
        .or_else(|| std::env::var_os("DESK_SERVER_CONFIG").map(PathBuf::from))
        .ok_or_else(|| anyhow::anyhow!("--config / -f is required for this admin command"))?;
    let cfg = ServerConfig::load_from_path(&cfg_path)?;
    let pool = connect_sqlite(&cfg.database).await?;

    match cmd {
        AdminCommand::Migrate => {
            let val = json!({ "status": "ok", "database": cfg.database.url });
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Status", "ok".into()),
                        ("Database", cfg.database.url.clone()),
                    ],
                    fmt,
                );
            })
        }
        AdminCommand::Backup { remote: false } => {
            let backup = cfg
                .backup
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("[backup.s3] is not configured"))?;
            let key = run_sqlite_backup(&pool, backup).await?;
            let val = json!({ "backup_key": key });
            emit_output(global, &val, |fmt| {
                print_kv(&[("Backup key", key)], fmt);
            })
        }
        AdminCommand::Backup { remote: true } => unreachable!(),
        AdminCommand::Token(AdminTokenCommand::Create {
            sub,
            name,
            admin,
            project,
            ttl,
            alg,
        }) => {
            let state = AppState::from_config(cfg, pool).await?;
            let ttl_secs = ttl
                .as_deref()
                .map(humantime::parse_duration)
                .transpose()
                .context("parsing --ttl")?
                .map(|d| d.as_secs());
            let parsed_alg = alg.as_deref().map(str::parse::<TokenAlg>).transpose()?;
            let mut projects = BTreeMap::new();
            if project.is_empty() {
                projects.insert(
                    "*".into(),
                    if admin {
                        DeskProjectPermissions::full()
                    } else {
                        DeskProjectPermissions::member()
                    },
                );
            } else {
                for p in project {
                    projects.insert(p, DeskProjectPermissions::member());
                }
            }
            let desk_claims = DeskAccess {
                create_project: admin,
                projects,
            };
            let (jwt, claims) = state
                .mint_token(&sub, &name, admin, desk_claims, ttl_secs, parsed_alg)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let val = json!({
                "token": jwt,
                "jti": claims.jti,
                "sub": claims.sub,
                "exp": claims.exp,
            });
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Token", jwt.clone()),
                        ("JTI", claims.jti.clone()),
                        ("Subject", claims.sub.clone()),
                        ("Expires", claims.exp.to_string()),
                    ],
                    fmt,
                );
            })
        }
        AdminCommand::Token(AdminTokenCommand::Ls) => {
            let rows: Vec<TokenRecord> =
                sqlx::query_as("SELECT * FROM tokens ORDER BY created_at DESC")
                    .fetch_all(&pool)
                    .await?;
            emit_output(global, &rows, |fmt| {
                let mut t = Table::new(&["JTI", "SUBJECT", "NAME", "ALG", "EXPIRES", "REVOKED"]);
                for r in &rows {
                    t.row([
                        r.jti.as_str(),
                        r.subject.as_str(),
                        r.name.as_str(),
                        r.alg.as_str(),
                        &r.expires_at.to_string(),
                        if r.revoked_at.is_some() { "yes" } else { "no" },
                    ]);
                }
                t.print(fmt);
            })
        }
        AdminCommand::Token(AdminTokenCommand::Revoke { jti }) => {
            let now = oath::token::unix_now() as i64;
            revoke_token_cascade(
                &pool,
                &jti,
                "revoked",
                "admin-revoke",
                "UNKNOWN",
                now + 30 * 86_400,
                now,
            )
            .await?;
            let val = json!({ "revoked": jti });
            emit_output(global, &val, |fmt| {
                print_kv(&[("Revoked", jti)], fmt);
            })
        }
        AdminCommand::Token(AdminTokenCommand::Keygen { .. }) => unreachable!(),
        AdminCommand::Project(AdminProjectCommand::Create {
            key,
            name,
            repo,
            provider,
            storage,
            git_ref,
        }) => {
            let norm = normalize_project_key(&key)?;
            let veco_base = cfg.integrations.veco.as_ref().map(|v| v.url.as_str());
            let (binding_opt, url_opt) = if repo.contains("://") || repo.starts_with("git@") {
                (None, Some(repo.as_str()))
            } else {
                (Some(repo.as_str()), None)
            };
            let normalized =
                normalize_git_repo(provider.as_deref(), binding_opt, url_opt, veco_base)?;
            let storage_mode = validate_storage_mode(&storage)?;
            let git_ref_norm = validate_git_ref(&git_ref)?;
            let id = Uuid::now_v7().to_string();
            let now = now_iso();
            let mut tx = pool.begin().await?;
            sqlx::query(concat!(
                "INSERT INTO projects (id, key, name, description, icon, color, visibility, next_issue_number, ",
                "git_provider, repo_binding, repo_url, storage_mode, git_ref, created_at, updated_at) ",
                "VALUES (?, ?, ?, '', 'folder', '#6366f1', 'internal', 1, ?, ?, ?, ?, ?, ?, ?)"
            ))
            .bind(&id)
            .bind(&norm)
            .bind(name.trim())
            .bind(&normalized.git_provider)
            .bind(&normalized.repo_binding)
            .bind(&normalized.repo_url)
            .bind(&storage_mode)
            .bind(&git_ref_norm)
            .bind(&now)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
            for seed in DEFAULT_WORKFLOW_STATES {
                sqlx::query(
                    "INSERT INTO workflow_states (id, project_id, name, slug, category, color, position, is_default) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(Uuid::now_v7().to_string())
                .bind(&id)
                .bind(seed.name)
                .bind(seed.slug)
                .bind(seed.category)
                .bind(seed.color)
                .bind(seed.position)
                .bind(if seed.is_default { 1 } else { 0 })
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
            let val = json!({
                "id": id,
                "key": norm,
                "name": name,
                "git_provider": normalized.git_provider,
                "repo_binding": normalized.repo_binding,
                "repo_url": normalized.repo_url,
                "storage_mode": storage_mode,
                "git_ref": git_ref_norm,
            });
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", id),
                        ("Key", norm),
                        ("Name", name),
                        ("Provider", normalized.git_provider),
                        ("Repo", normalized.repo_binding),
                        ("Storage", storage_mode),
                    ],
                    fmt,
                );
            })
        }
        AdminCommand::Project(AdminProjectCommand::Ls) => {
            let rows: Vec<crate::db::models::Project> =
                sqlx::query_as("SELECT * FROM projects ORDER BY key ASC")
                    .fetch_all(&pool)
                    .await?;
            emit_output(global, &rows, |fmt| {
                let mut t = Table::new(&["KEY", "NAME", "STORAGE", "REPO"]);
                for p in &rows {
                    t.row([
                        p.key.as_str(),
                        p.name.as_str(),
                        p.storage_mode.as_str(),
                        p.repo_binding.as_deref().unwrap_or("-"),
                    ]);
                }
                t.print(fmt);
            })
        }
    }
}
