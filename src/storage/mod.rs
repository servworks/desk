pub mod gc;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use chrono::Utc;
use oath::{
    config::resolve_credential_path,
    s3::{S3Client, S3Config},
};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use crate::config::{BackupConfig, StorageConfig};

#[derive(Clone)]
pub enum AttachmentStore {
    Local {
        dir: PathBuf,
    },
    S3 {
        client: Box<S3Client>,
        local_dir: PathBuf,
    },
}

fn non_empty_cred_file(path: &Path) -> bool {
    let resolved = resolve_credential_path(path);
    std::fs::read_to_string(resolved)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
}

fn s3_credentials_ready(cfg: &S3Config) -> bool {
    let static_ok = cfg
        .access_key_file
        .as_deref()
        .is_some_and(non_empty_cred_file)
        && cfg
            .secret_key_file
            .as_deref()
            .is_some_and(non_empty_cred_file);
    let ephemeral_ok = cfg
        .credentials_url
        .as_deref()
        .is_some_and(|u| !u.trim().is_empty())
        && cfg.token_file.as_deref().is_some_and(non_empty_cred_file);
    static_ok || ephemeral_ok
}

pub struct StoredObject {
    pub backend: &'static str,
    pub storage_key: String,
    pub sha256: String,
    pub size_bytes: i64,
}

impl AttachmentStore {
    pub fn backend_name(&self) -> &'static str {
        match self {
            Self::Local { .. } => "local",
            Self::S3 { .. } => "silo",
        }
    }

    pub fn from_config(cfg: &StorageConfig) -> Result<Self> {
        std::fs::create_dir_all(&cfg.local_dir).with_context(|| {
            format!("creating local attachment dir {}", cfg.local_dir.display())
        })?;
        if let Some(ref s3_cfg) = cfg.s3 {
            if s3_credentials_ready(s3_cfg) {
                let client = S3Client::new(s3_cfg.clone())?;
                return Ok(Self::S3 {
                    client: Box::new(client),
                    local_dir: cfg.local_dir.clone(),
                });
            }
            tracing::warn!(
                bucket = %s3_cfg.bucket,
                endpoint = %s3_cfg.endpoint,
                "S3 artifact credentials are missing or empty; falling back to local attachment storage"
            );
        }
        Ok(Self::Local {
            dir: cfg.local_dir.clone(),
        })
    }

    pub async fn put(&self, data: &[u8], content_type: &str) -> Result<StoredObject> {
        let sha256 = hex::encode(Sha256::digest(data));
        let key = format!("{}/{}/{}", &sha256[0..2], &sha256[2..4], sha256);
        let size_bytes = data.len() as i64;
        match self {
            Self::Local { dir } => {
                let target = dir.join(&key);
                if let Some(parent) = target.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                if !tokio::fs::try_exists(&target).await.unwrap_or(false) {
                    tokio::fs::write(&target, data).await?;
                }
                Ok(StoredObject {
                    backend: "local",
                    storage_key: key,
                    sha256,
                    size_bytes,
                })
            }
            Self::S3 { client, .. } => {
                client.put_object(&key, data.to_vec(), content_type).await?;
                Ok(StoredObject {
                    backend: "silo",
                    storage_key: key,
                    sha256,
                    size_bytes,
                })
            }
        }
    }

    pub async fn get(&self, storage_key: &str) -> Result<Vec<u8>> {
        self.get_from_backend(self.backend_name(), storage_key)
            .await
    }

    pub async fn get_from_backend(&self, backend: &str, storage_key: &str) -> Result<Vec<u8>> {
        ensure!(
            !storage_key.contains("..") && !storage_key.starts_with('/'),
            "invalid storage key"
        );
        match self {
            Self::Local { dir } => {
                if backend != "local" {
                    return Err(anyhow::anyhow!(
                        "artifact stored on backend {backend:?} is unavailable while server runs in local storage mode"
                    ));
                }
                let target = dir.join(storage_key);
                tokio::fs::read(&target)
                    .await
                    .with_context(|| format!("reading attachment {}", target.display()))
            }
            Self::S3 { client, local_dir } => {
                if backend == "local" {
                    let target = local_dir.join(storage_key);
                    return tokio::fs::read(&target).await.with_context(|| {
                        format!("reading legacy local attachment {}", target.display())
                    });
                }
                client
                    .get_object(storage_key)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("attachment object not found in storage"))
            }
        }
    }

    pub async fn delete(&self, storage_key: &str) -> Result<()> {
        self.delete_from_backend(self.backend_name(), storage_key)
            .await
    }

    pub async fn delete_from_backend(&self, backend: &str, storage_key: &str) -> Result<()> {
        ensure!(
            !storage_key.contains("..") && !storage_key.starts_with('/'),
            "invalid storage key"
        );
        match self {
            Self::Local { dir } => {
                if backend != "local" {
                    return Err(anyhow::anyhow!(
                        "artifact stored on backend {backend:?} is unavailable while server runs in local storage mode"
                    ));
                }
                let target = dir.join(storage_key);
                if tokio::fs::try_exists(&target).await.unwrap_or(false) {
                    let _ = tokio::fs::remove_file(&target).await;
                }
                Ok(())
            }
            Self::S3 { client, local_dir } => {
                if backend == "local" {
                    let target = local_dir.join(storage_key);
                    if tokio::fs::try_exists(&target).await.unwrap_or(false) {
                        let _ = tokio::fs::remove_file(&target).await;
                    }
                    return Ok(());
                }
                client.delete_object(storage_key).await
            }
        }
    }
}

/// Runs a consistent SQLite VACUUM INTO snapshot and uploads it (optionally encrypted) via `oath::s3`.
pub async fn run_sqlite_backup(pool: &SqlitePool, backup: &BackupConfig) -> Result<String> {
    let dir = tempfile::tempdir().context("creating backup temp dir")?;
    let snap_path = dir.path().join("desk-snapshot.db");
    let escaped = snap_path.display().to_string().replace('\'', "''");
    sqlx::query(&format!("VACUUM INTO '{escaped}'"))
        .execute(pool)
        .await
        .context("running SQLite VACUUM INTO snapshot")?;

    let bytes = tokio::fs::read(&snap_path).await?;
    let client = S3Client::new(backup.s3.clone())?;
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let key = format!("desk-{stamp}.sqlite");
    client.put_backup_bytes(&key, &bytes).await?;
    if let Some(keep) = backup.s3.retention_count {
        let _ = client.prune_prefix("desk-", keep).await;
    }
    Ok(key)
}

pub fn local_storage_healthy(path: &Path) -> bool {
    path.exists() && path.is_dir()
}
