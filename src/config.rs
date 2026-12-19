use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use oath::{
    config::{AuthConfig, TlsConfig, load_secret_file, resolve_credential_path},
    s3::S3Config,
};
use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default, alias = "public_url")]
    pub public_url: Option<String>,
    #[serde(default, alias = "allowed_hosts")]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub backup: Option<BackupConfig>,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub webhooks: WebhooksConfig,
    #[serde(default)]
    pub integrations: IntegrationsConfig,
}

fn default_listen() -> String {
    "127.0.0.1:8070".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct DatabaseConfig {
    #[serde(default = "default_db_url")]
    pub url: String,
    #[serde(default = "default_max_connections", alias = "max_connections")]
    pub max_connections: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: default_db_url(),
            max_connections: default_max_connections(),
        }
    }
}

fn default_db_url() -> String {
    "sqlite:///var/lib/desk/desk.db?mode=rwc".into()
}

fn default_max_connections() -> u32 {
    8
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct StorageConfig {
    #[serde(default = "default_local_dir", alias = "local_dir")]
    pub local_dir: PathBuf,
    #[serde(
        default = "default_max_attachment_bytes",
        alias = "max_attachment_bytes"
    )]
    pub max_attachment_bytes: usize,
    #[serde(default)]
    pub s3: Option<S3Config>,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            local_dir: default_local_dir(),
            max_attachment_bytes: default_max_attachment_bytes(),
            s3: None,
        }
    }
}

fn default_local_dir() -> PathBuf {
    PathBuf::from("/var/lib/desk/attachments")
}

fn default_max_attachment_bytes() -> usize {
    25 * 1024 * 1024
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct BackupConfig {
    #[serde(default = "default_backup_interval", with = "humantime_serde")]
    pub interval: Duration,
    pub s3: S3Config,
}

fn default_backup_interval() -> Duration {
    Duration::from_secs(6 * 3600)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct WebhooksConfig {
    #[serde(default, alias = "git_secret_file")]
    pub git_secret_file: Option<PathBuf>,
    #[serde(default, alias = "cast_secret_file")]
    pub cast_secret_file: Option<PathBuf>,
}

impl WebhooksConfig {
    pub fn load_git_secret(&self) -> Result<Option<Zeroizing<String>>> {
        self.git_secret_file
            .as_deref()
            .map(|p| load_secret_file(p, "webhooks.git-secret-file"))
            .transpose()
    }

    pub fn load_cast_secret(&self) -> Result<Option<Zeroizing<String>>> {
        self.cast_secret_file
            .as_deref()
            .map(|p| load_secret_file(p, "webhooks.cast-secret-file"))
            .transpose()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct IntegrationsConfig {
    #[serde(default)]
    pub git: Option<GitIntegrationConfig>,
    #[serde(default)]
    pub veco: Option<SiblingServiceConfig>,
    #[serde(default)]
    pub cast: Option<SiblingServiceConfig>,
    #[serde(default)]
    pub bank: Option<SiblingServiceConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct GitIntegrationConfig {
    #[serde(default, alias = "ssh_key_file")]
    pub ssh_key_file: Option<PathBuf>,
    #[serde(default, alias = "ssh_user")]
    pub ssh_user: Option<String>,
    #[serde(default, alias = "ssh_port")]
    pub ssh_port: Option<u16>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SiblingServiceConfig {
    pub url: String,
    #[serde(default, alias = "token_file")]
    pub token_file: Option<PathBuf>,
    #[serde(default, alias = "ssh_key_file")]
    pub ssh_key_file: Option<PathBuf>,
    #[serde(default, alias = "ssh_user")]
    pub ssh_user: Option<String>,
    #[serde(default, alias = "ssh_port")]
    pub ssh_port: Option<u16>,
}

impl SiblingServiceConfig {
    pub fn validate(&self, label: &str) -> Result<()> {
        let parsed = Url::parse(self.url.trim())
            .with_context(|| format!("invalid integrations.{label}.url"))?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "integrations.{label}.url must use http or https"
        );
        Ok(())
    }

    pub fn load_token(&self, label: &str) -> Result<Option<Zeroizing<String>>> {
        self.token_file
            .as_deref()
            .map(|p| load_secret_file(p, &format!("integrations.{label}.token-file")))
            .transpose()
    }
}

impl ServerConfig {
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("parsing TOML config {}", path.display()))?;
        cfg.validate_syntax()?;
        Ok(cfg)
    }

    pub fn listen_addr(&self) -> Result<SocketAddr> {
        self.listen
            .parse()
            .with_context(|| format!("invalid listen address {:?}", self.listen))
    }

    pub fn validate_syntax(&self) -> Result<()> {
        let _ = self.listen_addr()?;
        ensure!(
            self.database.url.starts_with("sqlite:") || !self.database.url.contains("://"),
            "desk only supports SQLite database URLs (sqlite://...)"
        );
        if let Some(ref pub_url) = self.public_url {
            let parsed = Url::parse(pub_url.trim())
                .with_context(|| format!("invalid public-url {pub_url:?}"))?;
            ensure!(
                matches!(parsed.scheme(), "http" | "https"),
                "public-url must use http or https"
            );
        }
        if let Some(ref s3) = self.storage.s3 {
            s3.validate()?;
        }
        if let Some(ref backup) = self.backup {
            backup.s3.validate()?;
        }
        if let Some(ref v) = self.integrations.veco {
            v.validate("veco")?;
        }
        if let Some(ref c) = self.integrations.cast {
            c.validate("cast")?;
        }
        if let Some(ref b) = self.integrations.bank {
            b.validate("bank")?;
        }
        Ok(())
    }

    pub fn validate_runtime_files(&self) -> Result<()> {
        if let Some(ref tls) = self.tls {
            tls.validate()?;
        }
        if let Some(ref p) = self.webhooks.git_secret_file {
            let resolved = resolve_credential_path(p);
            ensure!(
                resolved.exists(),
                "webhooks.git-secret-file missing: {}",
                resolved.display()
            );
        }
        if let Some(ref p) = self.webhooks.cast_secret_file {
            let resolved = resolve_credential_path(p);
            ensure!(
                resolved.exists(),
                "webhooks.cast-secret-file missing: {}",
                resolved.display()
            );
        }
        Ok(())
    }
}
