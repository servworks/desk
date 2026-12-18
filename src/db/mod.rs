pub mod models;

use std::str::FromStr;

use anyhow::{Context, Result};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use crate::config::DatabaseConfig;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

pub async fn connect_sqlite(cfg: &DatabaseConfig) -> Result<SqlitePool> {
    let raw = cfg.url.trim();
    let normalized = if raw.starts_with("sqlite:") {
        raw.to_owned()
    } else {
        format!("sqlite://{raw}")
    };

    if let Some(path_part) = normalized
        .strip_prefix("sqlite://")
        .or_else(|| normalized.strip_prefix("sqlite:"))
    {
        let file_path = path_part.split('?').next().unwrap_or(path_part);
        if !file_path.is_empty() && file_path != ":memory:" {
            let p = std::path::Path::new(file_path);
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating sqlite directory {}", parent.display()))?;
            }
        }
    }

    let opts = SqliteConnectOptions::from_str(&normalized)
        .with_context(|| format!("parsing sqlite URL {normalized:?}"))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(cfg.max_connections.max(1))
        .connect_with(opts)
        .await
        .with_context(|| format!("connecting to sqlite database {normalized:?}"))?;

    MIGRATOR
        .run(&pool)
        .await
        .context("running sqlite migrations")?;
    Ok(pool)
}

pub async fn health_check(pool: &SqlitePool) -> Result<()> {
    sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(pool)
        .await
        .context("sqlite health query")?;
    Ok(())
}
