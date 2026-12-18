use std::net::SocketAddr;

use axum::{
    Json,
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect},
};
use chrono::Utc;
use oath::{
    flows::{parse_and_validate_ssh_pubkey, validate_loopback_callback, verify_ssh_signature},
    revocation::verify_and_parse_revocation_webhook,
    token::REVOCATION_SIGNATURE_HEADER,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::{DeskClaims, ProjectPerm, SSH_NAMESPACE},
    db::models::SshKeyRecord,
    error::{ApiError, ApiResult},
    server::state::AppState,
};

pub async fn whoami(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    Ok(Json(json!({
        "sub": principal.sub,
        "admin": principal.admin,
        "auth_method": principal.auth_method,
        "jti": principal.jti,
        "groups": principal.groups,
        "desk": principal.desk,
    })))
}

#[derive(Deserialize)]
pub struct CliLoginQuery {
    pub redirect_uri: String,
    pub state: String,
}

pub async fn cli_login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<CliLoginQuery>,
) -> ApiResult<impl IntoResponse> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let mut redirect = validate_loopback_callback(&q.redirect_uri)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let code = state
        .flows
        .mint_web_code(principal.sub, q.state.clone(), principal.desk)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    redirect
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q.state);
    Ok(Redirect::temporary(redirect.as_str()))
}

#[derive(Deserialize)]
pub struct CliExchangeBody {
    pub code: String,
    pub state: String,
}

pub async fn cli_exchange(
    State(state): State<AppState>,
    Json(body): Json<CliExchangeBody>,
) -> ApiResult<Json<Value>> {
    let pending = state
        .flows
        .consume_web_code(&body.code, &body.state)
        .map_err(|e| ApiError::Unauthorized(e.to_string()))?;
    let (token, claims) = state
        .mint_token(&pending.sub, "cli-web", false, pending.scope, None, None)
        .await?;
    Ok(Json(json!({
        "token": token,
        "jti": claims.jti,
        "sub": claims.sub,
        "exp": claims.exp,
    })))
}

#[derive(Deserialize)]
pub struct AddSshKeyBody {
    pub name: String,
    pub public_key: String,
}

pub async fn add_ssh_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<AddSshKeyBody>,
) -> ApiResult<Json<SshKeyRecord>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let name = body.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiError::BadRequest(
            "ssh key name must be 1..100 chars".into(),
        ));
    }
    let validated = parse_and_validate_ssh_pubkey(body.public_key.trim())
        .map_err(|e| ApiError::BadRequest(format!("invalid SSH public key: {e}")))?;
    let rec = SshKeyRecord {
        id: Uuid::now_v7().to_string(),
        subject: principal.sub,
        name: name.to_owned(),
        fingerprint: validated.fingerprint,
        public_key: validated.public_key,
        created_at: Utc::now().to_rfc3339(),
        last_used_at: None,
    };
    sqlx::query(
        "INSERT INTO ssh_keys (id, subject, name, fingerprint, public_key, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&rec.id)
    .bind(&rec.subject)
    .bind(&rec.name)
    .bind(&rec.fingerprint)
    .bind(&rec.public_key)
    .bind(&rec.created_at)
    .execute(&state.pool)
    .await?;
    Ok(Json(rec))
}

#[derive(Deserialize)]
pub struct ListSshKeysQuery {
    #[serde(default)]
    pub all: bool,
}

pub async fn list_ssh_keys(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ListSshKeysQuery>,
) -> ApiResult<Json<Vec<SshKeyRecord>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let rows: Vec<SshKeyRecord> = if q.all && principal.admin {
        sqlx::query_as("SELECT * FROM ssh_keys ORDER BY created_at DESC")
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_as("SELECT * FROM ssh_keys WHERE subject = ? ORDER BY created_at DESC")
            .bind(&principal.sub)
            .fetch_all(&state.pool)
            .await?
    };
    Ok(Json(rows))
}

pub async fn delete_ssh_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let affected = if principal.admin {
        sqlx::query("DELETE FROM ssh_keys WHERE id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await?
            .rows_affected()
    } else {
        sqlx::query("DELETE FROM ssh_keys WHERE id = ? AND subject = ?")
            .bind(&id)
            .bind(&principal.sub)
            .execute(&state.pool)
            .await?
            .rows_affected()
    };
    if affected == 0 {
        return Err(ApiError::NotFound("ssh key not found".into()));
    }
    Ok(Json(json!({ "deleted": id })))
}

#[derive(Deserialize)]
pub struct SshChallengeBody {
    #[serde(default)]
    pub username: Option<String>,
}

pub async fn ssh_challenge(
    State(state): State<AppState>,
    Json(body): Json<SshChallengeBody>,
) -> ApiResult<Json<Value>> {
    let (id, challenge) = state
        .flows
        .mint_ssh_challenge(body.username, SSH_NAMESPACE.to_owned())
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    Ok(Json(json!({
        "challenge_id": id,
        "challenge": challenge,
        "namespace": SSH_NAMESPACE,
    })))
}

#[derive(Deserialize)]
pub struct SshVerifyBody {
    pub challenge_id: String,
    pub public_key: String,
    pub signature: String,
}

pub async fn ssh_verify(
    State(state): State<AppState>,
    Json(body): Json<SshVerifyBody>,
) -> ApiResult<Json<Value>> {
    let pending = state
        .flows
        .consume_ssh_challenge(&body.challenge_id)
        .map_err(|e| ApiError::Unauthorized(e.to_string()))?;
    let validated = parse_and_validate_ssh_pubkey(body.public_key.trim())
        .map_err(|e| ApiError::Unauthorized(format!("invalid public key: {e}")))?;
    let fp = validated.fingerprint;

    let key_rec: SshKeyRecord = sqlx::query_as("SELECT * FROM ssh_keys WHERE fingerprint = ?")
        .bind(&fp)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("unregistered SSH key".into()))?;

    if let Some(ref expected_user) = pending.username
        && expected_user != &key_rec.subject
    {
        return Err(ApiError::Unauthorized("SSH key subject mismatch".into()));
    }

    verify_ssh_signature(
        &key_rec.public_key,
        &pending.namespace,
        &pending.challenge,
        body.signature.trim(),
    )
    .map_err(|e| ApiError::Unauthorized(format!("SSH signature verification failed: {e}")))?;

    let _ = sqlx::query("UPDATE ssh_keys SET last_used_at = ? WHERE id = ?")
        .bind(Utc::now().to_rfc3339())
        .bind(&key_rec.id)
        .execute(&state.pool)
        .await;

    let mut projects = std::collections::BTreeMap::new();
    projects.insert("*".into(), ProjectPerm::member());
    let desk_claims = DeskClaims {
        create_project: true,
        projects,
    };
    let (token, claims) = state
        .mint_token(&key_rec.subject, "cli-ssh", false, desk_claims, None, None)
        .await?;
    Ok(Json(json!({
        "token": token,
        "jti": claims.jti,
        "sub": claims.sub,
        "exp": claims.exp,
    })))
}

pub async fn receive_revocation_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let secret = state
        .revocation_webhook_secret
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("revocation webhook secret not configured".into()))?;
    let sig = headers
        .get(REVOCATION_SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok());
    let payload = verify_and_parse_revocation_webhook(secret.as_bytes(), sig, &body)
        .map_err(|e| ApiError::Unauthorized(e.to_string()))?;

    let now = oath::token::unix_now() as i64;
    let expires_at = payload.expires_at.unwrap_or(now + 30 * 86_400);
    let subject = payload.subject.unwrap_or_else(|| "external".into());

    sqlx::query(
        concat!(
            "INSERT INTO tokens (jti, subject, name, alg, scopes_json, created_at, expires_at, revoked_at) ",
            "VALUES (?, ?, 'revoked-webhook', 'EXTERNAL', '{}', ?, ?, ?) ",
            "ON CONFLICT(jti) DO UPDATE SET revoked_at = excluded.revoked_at"
        ),
    )
    .bind(&payload.jti)
    .bind(&subject)
    .bind(now)
    .bind(expires_at)
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({ "revoked": payload.jti })))
}
