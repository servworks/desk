use std::{collections::BTreeMap, net::SocketAddr};

use axum::{
    Json,
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect},
};
use chrono::Utc;
use oath::{
    claims::{DeskAccess, DeskProjectPermissions, ServworksClaims},
    flows::{
        parse_and_validate_ssh_pubkey, validate_login_state, validate_loopback_callback,
        verify_ssh_signature,
    },
    revocation::verify_and_parse_revocation_webhook,
    token::{REVOCATION_SIGNATURE_HEADER, TokenAlg, unix_now},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::{AuthPrincipal, SSH_NAMESPACE},
    db::models::{SshKeyRecord, TokenRecord},
    error::{ApiError, ApiResult},
    server::state::{AppState, WebLoginScope},
    storage::run_sqlite_backup,
};

fn validate_subset_audiences(
    principal: &AuthPrincipal,
    requested: Option<Vec<String>>,
) -> ApiResult<Vec<String>> {
    match requested {
        Some(auds) if !auds.is_empty() => {
            if !principal.admin {
                let allowed = |a: &String| {
                    if principal.audiences.is_empty() {
                        a == "desk"
                    } else {
                        principal.audiences.iter().any(|x| x == a)
                    }
                };
                if !auds.iter().all(allowed) {
                    return Err(ApiError::Forbidden(
                        "requested audiences exceed caller audiences".into(),
                    ));
                }
            }
            Ok(auds)
        }
        _ => {
            if !principal.audiences.is_empty() {
                Ok(principal.audiences.clone())
            } else {
                Ok(vec!["desk".into()])
            }
        }
    }
}

fn normalize_servworks_claims(mut claims: ServworksClaims) -> ServworksClaims {
    if claims.desk.is_none() && claims.extra.contains_key("desk") {
        let decoded = claims.desk_access();
        claims.desk = Some(decoded);
    }
    claims.extra.remove("desk");
    claims
}

fn validate_subset_claims(
    principal: &AuthPrincipal,
    requested: ServworksClaims,
) -> ApiResult<ServworksClaims> {
    let mut normalized = normalize_servworks_claims(requested);
    if !principal.admin {
        if normalized.admin {
            return Err(ApiError::Forbidden(
                "cannot escalate permissions to admin".into(),
            ));
        }
        if !principal.claims.is_subset_of(false, &normalized) {
            return Err(ApiError::Forbidden(
                "requested permissions exceed caller permissions".into(),
            ));
        }
        if let Some(ref req_desk) = normalized.desk
            && !principal.desk.is_subset_of(false, req_desk)
        {
            return Err(ApiError::Forbidden(
                "requested desk permissions exceed caller permissions".into(),
            ));
        }
    }
    normalized.admin &= principal.admin;
    Ok(normalized)
}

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
        "exp": principal.exp,
        "groups": principal.groups,
        "service": "desk",
        "desk": principal.desk,
    })))
}

#[derive(Deserialize)]
pub struct CliLoginQuery {
    #[serde(default)]
    pub callback: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    pub state: String,
}

pub async fn cli_login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<CliLoginQuery>,
) -> ApiResult<impl IntoResponse> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let raw_cb = q
        .callback
        .as_deref()
        .or(q.redirect_uri.as_deref())
        .ok_or_else(|| {
            ApiError::BadRequest("missing callback or redirect_uri query parameter".into())
        })?;
    let mut redirect =
        validate_loopback_callback(raw_cb).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    validate_login_state(&q.state).map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let scope = WebLoginScope {
        admin: principal.admin,
        desk: principal.desk,
        claims: principal.claims,
        audiences: principal.audiences,
    };
    let code = state
        .flows
        .mint_web_code(principal.sub, q.state.clone(), scope)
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
    let mut servworks = pending.scope.claims;
    servworks.admin = pending.scope.admin;
    servworks.desk = Some(pending.scope.desk);
    let auds = (!pending.scope.audiences.is_empty()).then_some(pending.scope.audiences);
    let (token, claims, _) = state
        .mint_token_full(&pending.sub, "cli-web", servworks, auds, None, None)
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
    #[serde(default)]
    pub claims: Option<ServworksClaims>,
    #[serde(default)]
    pub audiences: Option<Vec<String>>,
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

    let audiences = validate_subset_audiences(&principal, body.audiences)?;
    let effective_claims = match body.claims {
        Some(requested) => validate_subset_claims(&principal, requested)?,
        None => {
            let mut c = principal.claims.clone();
            c.admin = principal.admin;
            c.desk = Some(principal.desk.clone());
            c.extra.remove("desk");
            c
        }
    };
    let effective_admin = principal.admin && effective_claims.admin;
    let claims_json = serde_json::to_string(&effective_claims).unwrap_or_else(|_| "{}".into());
    let audiences_json = serde_json::to_string(&audiences).unwrap_or_else(|_| "[\"desk\"]".into());
    let expires_at = principal.exp.map(|e| e as i64);

    let rec = SshKeyRecord {
        id: Uuid::now_v7().to_string(),
        subject: principal.sub,
        name: name.to_owned(),
        fingerprint: validated.fingerprint,
        public_key: validated.public_key,
        admin: if effective_admin { 1 } else { 0 },
        claims_json,
        audiences_json,
        parent_jti: principal.jti,
        expires_at,
        created_at: Utc::now().to_rfc3339(),
        last_used_at: None,
    };
    sqlx::query(concat!(
        "INSERT INTO ssh_keys ",
        "(id, subject, name, fingerprint, public_key, admin, claims_json, audiences_json, parent_jti, expires_at, created_at) ",
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ))
    .bind(&rec.id)
    .bind(&rec.subject)
    .bind(&rec.name)
    .bind(&rec.fingerprint)
    .bind(&rec.public_key)
    .bind(rec.admin)
    .bind(&rec.claims_json)
    .bind(&rec.audiences_json)
    .bind(&rec.parent_jti)
    .bind(rec.expires_at)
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

    if let Some(ref pjti) = key_rec.parent_jti {
        let row: Option<(Option<i64>,)> =
            sqlx::query_as("SELECT revoked_at FROM tokens WHERE jti = ?")
                .bind(pjti)
                .fetch_optional(&state.pool)
                .await?;
        if matches!(row, Some((Some(_),))) {
            return Err(ApiError::Unauthorized(
                "parent session for SSH key has been revoked".into(),
            ));
        }
    }

    let ttl_cap = if let Some(exp) = key_rec.expires_at {
        let now = unix_now();
        let rem = (exp.max(0) as u64).saturating_sub(now);
        if rem == 0 {
            return Err(ApiError::Unauthorized(
                "SSH key parent session expired".into(),
            ));
        }
        Some(rem.min(state.default_token_ttl_secs))
    } else {
        None
    };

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

    let mut stored_claims: ServworksClaims =
        serde_json::from_str(&key_rec.claims_json).unwrap_or_default();
    stored_claims = normalize_servworks_claims(stored_claims);
    let effective_admin = key_rec.admin != 0 && stored_claims.admin;
    stored_claims.admin = effective_admin;
    if stored_claims.desk.is_none() {
        stored_claims.desk = Some(DeskAccess::default());
    }
    let audiences: Vec<String> = serde_json::from_str(&key_rec.audiences_json)
        .ok()
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["desk".into()]);

    let (token, claims, _) = state
        .mint_token_full(
            &key_rec.subject,
            &format!("ssh:{}", key_rec.name),
            stored_claims,
            Some(audiences),
            ttl_cap,
            None,
        )
        .await?;
    Ok(Json(json!({
        "token": token,
        "jti": claims.jti,
        "sub": claims.sub,
        "exp": claims.exp,
    })))
}

// --- Token CRUD (/api/v1/tokens) ---

pub async fn list_tokens(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let rows: Vec<TokenRecord> = if principal.admin {
        sqlx::query_as("SELECT * FROM tokens ORDER BY created_at DESC")
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_as("SELECT * FROM tokens WHERE subject = ? ORDER BY created_at DESC")
            .bind(&principal.sub)
            .fetch_all(&state.pool)
            .await?
    };
    Ok(Json(json!({ "tokens": rows })))
}

pub async fn get_token(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(jti): Path<String>,
) -> ApiResult<Json<TokenRecord>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let rec: TokenRecord = sqlx::query_as("SELECT * FROM tokens WHERE jti = ?")
        .bind(&jti)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("token not found".into()))?;
    if !principal.admin && rec.subject != principal.sub {
        return Err(ApiError::Forbidden(
            "insufficient permissions to view token".into(),
        ));
    }
    Ok(Json(rec))
}

#[derive(Deserialize)]
pub struct CreateTokenBody {
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub admin: Option<bool>,
    #[serde(default)]
    pub create_project: Option<bool>,
    #[serde(default)]
    pub projects: Option<Vec<String>>,
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub audiences: Option<Vec<String>>,
    #[serde(default)]
    pub claims: Option<ServworksClaims>,
}

pub async fn create_token(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateTokenBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let sub = match body.sub.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) if s != principal.sub => {
            principal.require_admin()?;
            s.to_owned()
        }
        Some(s) => s.to_owned(),
        None => principal.sub.clone(),
    };

    let alg = match body.alg.as_deref() {
        Some(a) => Some(
            a.parse::<TokenAlg>()
                .map_err(|e| ApiError::BadRequest(e.to_string()))?,
        ),
        None => None,
    };
    if matches!(body.ttl_seconds, Some(0)) {
        return Err(ApiError::BadRequest("ttl_seconds must be > 0".into()));
    }

    let requested_claims = if let Some(mut c) = body.claims {
        if body.admin == Some(true) {
            c.admin = true;
        }
        c
    } else if body.admin.is_some() || body.create_project.is_some() || body.projects.is_some() {
        let want_admin = body.admin.unwrap_or(false);
        let mut projects = BTreeMap::new();
        match body.projects {
            Some(list) if !list.is_empty() => {
                for p in list {
                    projects.insert(
                        p,
                        if want_admin {
                            DeskProjectPermissions::full()
                        } else {
                            DeskProjectPermissions::member()
                        },
                    );
                }
            }
            _ => {
                projects.insert(
                    "*".into(),
                    if want_admin {
                        DeskProjectPermissions::full()
                    } else {
                        DeskProjectPermissions::member()
                    },
                );
            }
        }
        ServworksClaims {
            admin: want_admin,
            desk: Some(DeskAccess {
                create_project: body.create_project.unwrap_or(want_admin),
                projects,
            }),
            ..Default::default()
        }
    } else {
        let mut c = principal.claims.clone();
        c.admin = principal.admin;
        c.desk = Some(principal.desk.clone());
        c
    };

    let effective_claims = validate_subset_claims(&principal, requested_claims)?;
    let audiences = validate_subset_audiences(&principal, body.audiences)?;
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("api-token")
        .to_owned();

    let (jwt, claims, used_alg) = state
        .mint_token_full(
            &sub,
            &name,
            effective_claims,
            Some(audiences.clone()),
            body.ttl_seconds,
            alg,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "token": jwt,
            "jti": claims.jti,
            "sub": claims.sub,
            "name": name,
            "alg": used_alg.as_str(),
            "audiences": audiences,
            "expires_at": claims.exp,
        })),
    ))
}

#[derive(Deserialize, Default)]
pub struct RotateTokenBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    #[serde(default)]
    pub alg: Option<String>,
}

pub async fn rotate_token(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(jti): Path<String>,
    body: Option<Json<RotateTokenBody>>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let existing: TokenRecord = sqlx::query_as("SELECT * FROM tokens WHERE jti = ?")
        .bind(&jti)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("token not found".into()))?;
    if !principal.admin && existing.subject != principal.sub {
        return Err(ApiError::Forbidden(
            "insufficient permissions to rotate token".into(),
        ));
    }
    if existing.revoked_at.is_some() {
        return Err(ApiError::Conflict("cannot rotate a revoked token".into()));
    }

    let req = body.map(|b| b.0).unwrap_or_default();
    if matches!(req.ttl_seconds, Some(0)) {
        return Err(ApiError::BadRequest("ttl_seconds must be > 0".into()));
    }
    let alg = match req.alg.as_deref() {
        Some(a) => Some(
            a.parse::<TokenAlg>()
                .map_err(|e| ApiError::BadRequest(e.to_string()))?,
        ),
        None => existing.alg.parse::<TokenAlg>().ok(),
    };
    let stored_claims: ServworksClaims =
        serde_json::from_str(&existing.scopes_json).unwrap_or_default();
    let effective_claims = validate_subset_claims(&principal, stored_claims)?;
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| existing.name.clone());

    let (jwt, claims, used_alg) = state
        .mint_token_full(
            &existing.subject,
            &name,
            effective_claims,
            None,
            req.ttl_seconds,
            alg,
        )
        .await?;

    let now = unix_now() as i64;
    sqlx::query("UPDATE tokens SET revoked_at = ? WHERE jti = ?")
        .bind(now)
        .bind(&jti)
        .execute(&state.pool)
        .await?;

    Ok(Json(json!({
        "token": jwt,
        "jti": claims.jti,
        "rotated_from": jti,
        "sub": claims.sub,
        "name": name,
        "alg": used_alg.as_str(),
        "expires_at": claims.exp,
    })))
}

pub async fn revoke_token(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(jti): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let existing: Option<TokenRecord> = sqlx::query_as("SELECT * FROM tokens WHERE jti = ?")
        .bind(&jti)
        .fetch_optional(&state.pool)
        .await?;
    if !principal.admin {
        match existing {
            Some(ref rec) if rec.subject == principal.sub => {}
            Some(_) => {
                return Err(ApiError::Forbidden(
                    "insufficient permissions to revoke token".into(),
                ));
            }
            None => return Err(ApiError::NotFound("token not found".into())),
        }
    }

    let now = unix_now() as i64;
    let affected = sqlx::query("UPDATE tokens SET revoked_at = ? WHERE jti = ?")
        .bind(now)
        .bind(&jti)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        sqlx::query(
            "INSERT INTO tokens (jti, subject, name, alg, scopes_json, created_at, expires_at, revoked_at) VALUES (?, 'revoked', 'api-revoke', 'EXTERNAL', '{}', ?, ?, ?)",
        )
        .bind(&jti)
        .bind(now)
        .bind(now + 30 * 86_400)
        .bind(now)
        .execute(&state.pool)
        .await?;
    }

    Ok(Json(json!({ "revoked": jti })))
}

pub async fn admin_backup(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    principal.require_admin()?;
    let backup = state
        .config
        .backup
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("[backup.s3] is not configured".into()))?;
    let key = run_sqlite_backup(&state.pool, backup)
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(json!({ "backup_key": key })))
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

    let now = unix_now() as i64;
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
