use std::{collections::HashSet, net::SocketAddr, sync::Arc};

use anyhow::Result;
use axum::http::HeaderMap;
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use oath::{
    claims::{DeskAccess, ServworksClaims},
    config::LoadedProxyAuth,
    flows::AuthFlows,
    jwks::JwksCache,
    token::{Claims, TokenAlg, TokenVerifier, unix_now},
};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::SqlitePool;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::{AuthPrincipal, extract_bearer_token, principal_from_claims, resolve_proxy_principal},
    config::ServerConfig,
    domain::events::EventBus,
    error::{ApiError, ApiResult},
    observability::Metrics,
    storage::AttachmentStore,
};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct WebLoginScope {
    pub admin: bool,
    pub desk: DeskAccess,
    pub claims: ServworksClaims,
    pub audiences: Vec<String>,
    pub max_exp: Option<u64>,
    pub parent_jti: Option<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub pool: SqlitePool,
    pub store: AttachmentStore,
    pub events: EventBus,
    pub metrics: Arc<Metrics>,
    pub http: Client,
    pub verifier: Option<Arc<TokenVerifier>>,
    pub jwks: Option<JwksCache>,
    pub proxy: Option<Arc<LoadedProxyAuth>>,
    pub flows: AuthFlows<WebLoginScope>,
    pub revocation_webhook_secret: Option<Zeroizing<String>>,
    pub git_webhook_secret: Option<Zeroizing<String>>,
    pub cast_webhook_secret: Option<Zeroizing<String>>,
    pub require_registered_jti: bool,
    pub default_token_ttl_secs: u64,
}

impl AppState {
    pub async fn from_config(config: ServerConfig, pool: SqlitePool) -> Result<Self> {
        let store = AttachmentStore::from_config(&config.storage)?;
        let http = oath::client::build_http_client(std::time::Duration::from_secs(15))?;

        let (verifier, jwks, rev_secret, req_jti, default_ttl) =
            if let Some(ref tc) = config.auth.token {
                let v = tc.load_verifier()?;
                let jwks_cache = if let Some(ref url) = tc.jwks_url {
                    let cache = JwksCache::new(v.clone(), url.clone())?;
                    let _ = cache.refresh().await;
                    Some(cache)
                } else {
                    None
                };
                let rev_sec = tc.load_revocation_webhook_secret()?;
                (
                    Some(Arc::new(v)),
                    jwks_cache,
                    rev_sec,
                    tc.require_registered_jti,
                    tc.default_ttl.as_secs().max(60),
                )
            } else {
                (None, None, None, false, 30 * 86_400)
            };

        let proxy = config
            .auth
            .proxy
            .as_ref()
            .map(oath::config::ProxyAuthConfig::load)
            .transpose()?
            .map(Arc::new);

        let git_webhook_secret = config.webhooks.load_git_secret()?;
        let cast_webhook_secret = config.webhooks.load_cast_secret()?;

        Ok(Self {
            config: Arc::new(config),
            pool,
            store,
            events: EventBus::new(),
            metrics: Arc::new(Metrics::default()),
            http,
            verifier,
            jwks,
            proxy,
            flows: AuthFlows::new(),
            revocation_webhook_secret: rev_secret,
            git_webhook_secret,
            cast_webhook_secret,
            require_registered_jti: req_jti,
            default_token_ttl_secs: default_ttl,
        })
    }

    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
    ) -> ApiResult<AuthPrincipal> {
        if let Some(token) = extract_bearer_token(headers) {
            let claims = if let Some(ref jwks) = self.jwks {
                jwks.verify(token)
                    .await
                    .map_err(|e| ApiError::Unauthorized(format!("invalid token: {e}")))?
            } else if let Some(ref verifier) = self.verifier {
                verifier
                    .verify(token)
                    .map_err(|e| ApiError::Unauthorized(format!("invalid token: {e}")))?
            } else {
                return Err(ApiError::Unauthorized(
                    "token authentication is not configured".into(),
                ));
            };

            if self.require_registered_jti {
                let exists: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM tokens WHERE jti = ?")
                    .bind(&claims.jti)
                    .fetch_optional(&self.pool)
                    .await?;
                if exists.is_none() {
                    return Err(ApiError::Unauthorized("token jti is not registered".into()));
                }
            }
            if self.is_revoked_chain(&claims.jti).await? {
                return Err(ApiError::Unauthorized("token has been revoked".into()));
            }
            return Ok(principal_from_claims(&claims));
        }

        if let Some(ref proxy) = self.proxy
            && let Some(principal) = resolve_proxy_principal(proxy, headers, peer.map(|s| s.ip()))?
        {
            return Ok(principal);
        }

        Err(ApiError::Unauthorized("authentication required".into()))
    }

    pub async fn is_revoked_chain(&self, jti: &str) -> ApiResult<bool> {
        is_revoked_chain_pool(&self.pool, jti)
            .await
            .map_err(Into::into)
    }

    pub async fn mint_token(
        &self,
        sub: &str,
        name: &str,
        admin: bool,
        desk_claims: DeskAccess,
        ttl_secs: Option<u64>,
        alg: Option<TokenAlg>,
    ) -> ApiResult<(String, Claims)> {
        let servworks = ServworksClaims {
            admin,
            desk: Some(desk_claims),
            ..Default::default()
        };
        let (jwt, claims, _) = self
            .mint_token_full(sub, name, servworks, None, ttl_secs, alg, None)
            .await?;
        Ok((jwt, claims))
    }

    pub fn default_token_audience(&self) -> String {
        self.config
            .auth
            .token
            .as_ref()
            .and_then(|t| t.audience.clone())
            .unwrap_or_else(|| "desk".into())
    }

    pub fn sign_token_full(
        &self,
        sub: &str,
        mut servworks: ServworksClaims,
        audiences: Option<Vec<String>>,
        ttl_secs: Option<u64>,
        alg: Option<TokenAlg>,
    ) -> ApiResult<(String, Claims, TokenAlg, Vec<String>, u64)> {
        let verifier = self
            .verifier
            .as_ref()
            .ok_or_else(|| ApiError::Unavailable("token signing key not configured".into()))?;
        let now = unix_now();
        let max_ttl = self
            .config
            .auth
            .token
            .as_ref()
            .map(|t| t.max_ttl.as_secs().max(60))
            .unwrap_or(365 * 86_400);
        let ttl_val = ttl_secs
            .unwrap_or(self.default_token_ttl_secs)
            .min(max_ttl)
            .max(1);
        let ttl = std::time::Duration::from_secs(ttl_val);
        let default_aud = self.default_token_audience();
        let auds = match audiences {
            Some(list) if !list.is_empty() => list,
            _ => vec![default_aud],
        };

        if servworks.desk.is_none() && servworks.extra.contains_key("desk") {
            let decoded = servworks.desk_access();
            servworks.desk = Some(decoded);
        }
        servworks.extra.remove("desk");

        let (jwt, claims, effective_alg) = verifier
            .issue(sub.to_owned(), ttl, auds.clone(), servworks, alg)
            .map_err(|e| ApiError::Unavailable(e.to_string()))?;

        Ok((jwt, claims, effective_alg, auds, now))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn mint_token_full(
        &self,
        sub: &str,
        name: &str,
        servworks: ServworksClaims,
        audiences: Option<Vec<String>>,
        ttl_secs: Option<u64>,
        alg: Option<TokenAlg>,
        parent_jti: Option<&str>,
    ) -> ApiResult<(String, Claims, TokenAlg)> {
        let (jwt, claims, effective_alg, auds, now) =
            self.sign_token_full(sub, servworks, audiences, ttl_secs, alg)?;
        let scopes_json = serde_json::to_string(&claims.servworks).unwrap_or_else(|_| "{}".into());
        let audiences_json = serde_json::to_string(&auds).unwrap_or_else(|_| "[\"desk\"]".into());
        let parent = parent_jti.filter(|s| !s.is_empty());
        sqlx::query(
            "INSERT INTO tokens (jti, subject, name, alg, scopes_json, parent_jti, audiences_json, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&claims.jti)
        .bind(sub)
        .bind(name)
        .bind(effective_alg.as_str())
        .bind(&scopes_json)
        .bind(parent)
        .bind(&audiences_json)
        .bind(now as i64)
        .bind(claims.exp as i64)
        .execute(&self.pool)
        .await?;

        Ok((jwt, claims, effective_alg))
    }

    pub async fn record_activity(
        &self,
        project_id: &str,
        ticket_id: Option<&str>,
        actor: &str,
        action: &str,
        detail: Value,
    ) {
        let id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
        let detail_json = detail.to_string();
        let _ = sqlx::query(
            "INSERT INTO activity_log (id, project_id, ticket_id, actor, action, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(project_id)
        .bind(ticket_id)
        .bind(actor)
        .bind(action)
        .bind(detail_json)
        .bind(now)
        .execute(&self.pool)
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn notify(
        &self,
        recipient: &str,
        ticket_id: Option<&str>,
        ticket_key: Option<&str>,
        kind: &str,
        actor: &str,
        title: &str,
        body: &str,
    ) {
        if recipient.is_empty() || recipient == actor {
            return;
        }
        let id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
        let _ = sqlx::query(
            "INSERT INTO notifications (id, recipient, ticket_id, ticket_key, kind, actor, title, body, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(recipient)
        .bind(ticket_id)
        .bind(ticket_key)
        .bind(kind)
        .bind(actor)
        .bind(title)
        .bind(body)
        .bind(now)
        .execute(&self.pool)
        .await;
    }

    pub fn emit_and_dispatch(
        &self,
        event: &str,
        project_id: Option<String>,
        project_key: Option<String>,
        ticket_key: Option<String>,
        actor: &str,
        data: Value,
    ) {
        let ev = self
            .events
            .publish(event, project_key, ticket_key.clone(), actor, data);
        let pool = self.pool.clone();
        let http = self.http.clone();
        let storage_dir = self.config.storage.local_dir.clone();
        let integrations = self.config.integrations.clone();
        let should_git_commit = event.starts_with("ticket.") || event.starts_with("comment.");
        let ev_name = event.to_owned();
        let actor_owned = actor.to_owned();
        let tkey = ticket_key.unwrap_or_default();
        tokio::spawn(async move {
            if should_git_commit
                && let Some(ref pid) = project_id
                && let Ok(Some(proj)) = sqlx::query_as::<_, crate::db::models::Project>(
                    "SELECT * FROM projects WHERE id = ?",
                )
                .bind(pid)
                .fetch_optional(&pool)
                .await
                && proj.storage_mode == "git"
                && crate::domain::git_store::project_has_bound_repo(&proj)
            {
                let msg = if tkey.is_empty() {
                    format!("desk: {ev_name} in {}", proj.key)
                } else {
                    format!("desk: {ev_name} {tkey}")
                };
                if let Err(err) = crate::domain::git_store::commit_and_push_project_snapshot(
                    &pool,
                    &storage_dir,
                    &integrations,
                    &proj,
                    &actor_owned,
                    &msg,
                )
                .await
                {
                    tracing::warn!(%err, project = %proj.key, "failed to commit/push refs/desk/state snapshot");
                }
            }
            dispatch_outbound_webhooks(pool, http, project_id, ev).await;
        });
    }
}

async fn dispatch_outbound_webhooks(
    pool: SqlitePool,
    http: Client,
    project_id: Option<String>,
    ev: crate::domain::events::DeskEvent,
) {
    let hooks: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, url, secret, events_json FROM webhooks_out WHERE enabled = 1 AND (project_id IS NULL OR project_id = ?)",
    )
    .bind(project_id.as_deref().unwrap_or(""))
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let payload = serde_json::to_vec(&ev).unwrap_or_default();
    for (hook_id, url, secret, events_json) in hooks {
        let subscribed: Vec<String> = serde_json::from_str(&events_json).unwrap_or_default();
        if !subscribed.iter().any(|e| e == "*" || e == &ev.event) {
            continue;
        }
        let mut req = http
            .post(&url)
            .header("content-type", "application/json")
            .header("x-desk-event", &ev.event)
            .header("x-desk-delivery", &ev.id)
            .body(payload.clone());
        if !secret.is_empty()
            && let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes())
        {
            mac.update(&payload);
            let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
            req = req.header("x-desk-signature-256", sig);
        }
        let (code, err_text) = match req.send().await {
            Ok(resp) => (Some(resp.status().as_u16() as i64), None),
            Err(err) => (None, Some(err.to_string())),
        };
        let _ = sqlx::query(
            "INSERT INTO webhook_deliveries (id, webhook_id, event, status_code, error, delivered_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(Uuid::now_v7().to_string())
        .bind(hook_id)
        .bind(&ev.event)
        .bind(code)
        .bind(err_text)
        .bind(Utc::now().to_rfc3339())
        .execute(&pool)
        .await;
    }
}

pub fn verify_hmac_sha256(secret: &[u8], body: &[u8], header_val: &str) -> bool {
    let expected_hex = header_val
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(header_val.trim());
    let Ok(provided) = hex::decode(expected_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&provided).is_ok()
}

pub async fn is_revoked_chain_conn(
    conn: &mut sqlx::SqliteConnection,
    jti: &str,
) -> Result<bool, sqlx::Error> {
    if jti.is_empty() {
        return Ok(false);
    }
    let mut visited = HashSet::new();
    let mut current = jti.to_owned();
    for _ in 0..16 {
        if !visited.insert(current.clone()) {
            return Ok(true);
        }
        let row: Option<(Option<i64>, Option<String>)> =
            sqlx::query_as("SELECT revoked_at, parent_jti FROM tokens WHERE jti = ?")
                .bind(&current)
                .fetch_optional(&mut *conn)
                .await?;
        match row {
            None => return Ok(false),
            Some((Some(_), _)) => return Ok(true),
            Some((None, Some(parent))) if !parent.is_empty() => current = parent,
            Some((None, _)) => return Ok(false),
        }
    }
    Ok(true)
}

pub async fn is_revoked_chain_pool(pool: &SqlitePool, jti: &str) -> Result<bool, sqlx::Error> {
    if jti.is_empty() {
        return Ok(false);
    }
    let mut conn = pool.acquire().await?;
    is_revoked_chain_conn(&mut conn, jti).await
}

pub async fn revoke_token_cascade(
    pool: &SqlitePool,
    jti: &str,
    subject: &str,
    name: &str,
    alg: &str,
    expires_at: i64,
    revoked_at: i64,
) -> Result<(), sqlx::Error> {
    let now = unix_now() as i64;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(concat!(
        "INSERT INTO tokens (jti, subject, name, alg, scopes_json, created_at, expires_at, revoked_at) ",
        "VALUES (?, ?, ?, ?, '{}', ?, ?, ?) ",
        "ON CONFLICT(jti) DO UPDATE SET revoked_at = COALESCE(tokens.revoked_at, excluded.revoked_at)"
    ))
    .bind(jti)
    .bind(subject)
    .bind(name)
    .bind(alg)
    .bind(now)
    .bind(expires_at)
    .bind(revoked_at)
    .execute(&mut *tx)
    .await?;
    sqlx::query(concat!(
        "WITH RECURSIVE tree(jti) AS (",
        "  SELECT ? ",
        "  UNION ",
        "  SELECT t.jti FROM tokens t JOIN tree ON t.parent_jti = tree.jti",
        ") ",
        "UPDATE tokens ",
        "SET revoked_at = COALESCE(revoked_at, ?) ",
        "WHERE jti IN (SELECT jti FROM tree)"
    ))
    .bind(jti)
    .bind(revoked_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

pub fn empty_obj() -> Value {
    json!({})
}
