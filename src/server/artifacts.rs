use std::{collections::HashMap, net::SocketAddr};

use axum::{
    Json,
    body::Body,
    extract::{ConnectInfo, Multipart, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, QueryBuilder};
use uuid::Uuid;

use crate::{
    auth::AuthPrincipal,
    db::models::{Attachment, TicketRow},
    domain::workflow::{artifact_kind_auto_pinned, validate_artifact_kind},
    error::{ApiError, ApiResult},
    server::{
        deserialize_double_option,
        plans::resolve_plan_ticket,
        projects::{require_bound_repo, resolve_project},
        state::{AppState, now_iso},
        tickets::resolve_ticket,
    },
    storage::gc::{ArtifactSweepReport, compute_project_artifact_stats, sweep_expired_artifacts},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactWithTicket {
    #[serde(flatten)]
    pub attachment: Attachment,
    pub ticket_key: String,
    pub ticket_title: String,
    pub ticket_kind: String,
}

#[derive(Debug, FromRow)]
struct ArtifactTicketRow {
    id: String,
    ticket_id: String,
    project_id: Option<String>,
    plan_id: Option<String>,
    kind: String,
    filename: String,
    content_type: String,
    size_bytes: i64,
    sha256: String,
    storage_backend: String,
    storage_key: String,
    pinned: i64,
    expires_at: Option<String>,
    state: String,
    expired_at: Option<String>,
    uploaded_by: String,
    created_at: String,
    ticket_key: String,
    ticket_title: String,
    ticket_kind: String,
}

impl From<ArtifactTicketRow> for ArtifactWithTicket {
    fn from(r: ArtifactTicketRow) -> Self {
        Self {
            attachment: Attachment {
                id: r.id,
                ticket_id: r.ticket_id,
                project_id: r.project_id,
                plan_id: r.plan_id,
                kind: r.kind,
                filename: r.filename,
                content_type: r.content_type,
                size_bytes: r.size_bytes,
                sha256: r.sha256,
                storage_backend: r.storage_backend,
                storage_key: r.storage_key,
                pinned: r.pinned,
                expires_at: r.expires_at,
                state: r.state,
                expired_at: r.expired_at,
                uploaded_by: r.uploaded_by,
                created_at: r.created_at,
            },
            ticket_key: r.ticket_key,
            ticket_title: r.ticket_title,
            ticket_kind: r.ticket_kind,
        }
    }
}

/// Computes an RFC 3339 expiration timestamp from pin status, explicit TTL, forever flag, and project default.
pub fn resolve_expires_at(
    _kind: &str,
    pinned: bool,
    ttl_days: Option<i64>,
    forever: bool,
    project_default_days: Option<i64>,
) -> Option<String> {
    if pinned || forever {
        return None;
    }
    let effective_days = ttl_days.or(project_default_days);
    match effective_days {
        Some(d) if d > 0 => Some((Utc::now() + Duration::days(d)).to_rfc3339()),
        _ => None,
    }
}

fn parse_bool_field(field_name: &str, raw: &str) -> ApiResult<Option<bool>> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.as_str() {
        "true" | "1" | "yes" | "on" => Ok(Some(true)),
        "false" | "0" | "no" | "off" => Ok(Some(false)),
        _ => Err(ApiError::BadRequest(format!(
            "invalid boolean value for {field_name}: {raw:?}"
        ))),
    }
}

async fn reevaluate_artifact_checks(state: &AppState, ticket_id: &str) {
    let _ =
        crate::server::checks::evaluate_artifact_checks_for_ticket(&state.pool, ticket_id).await;
}

#[derive(Debug, Default, Deserialize)]
pub struct UploadArtifactQuery {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub pinned: Option<bool>,
    #[serde(default)]
    pub ttl_days: Option<i64>,
    #[serde(default)]
    pub forever: Option<bool>,
}

/// Uploads a typed artifact blob to a ticket with retention TTL and auto-pin defaults.
pub async fn upload_ticket_artifact(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(query): Query<UploadArtifactQuery>,
    multipart: Multipart,
) -> ApiResult<(StatusCode, Json<Attachment>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    upload_artifact_for_ticket(state, principal, ticket, query, multipart).await
}

/// Uploads a typed artifact blob to a plan resolved by key, UUID, or slug.
pub async fn upload_plan_artifact(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(query): Query<UploadArtifactQuery>,
    multipart: Multipart,
) -> ApiResult<(StatusCode, Json<Attachment>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let plan = resolve_plan_ticket(&state, &key).await?;
    upload_artifact_for_ticket(state, principal, plan, query, multipart).await
}

async fn upload_artifact_for_ticket(
    state: AppState,
    principal: AuthPrincipal,
    ticket: TicketRow,
    query: UploadArtifactQuery,
    mut multipart: Multipart,
) -> ApiResult<(StatusCode, Json<Attachment>)> {
    principal.require_project_write(&ticket.project_key)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }
    let project = resolve_project(&state, &ticket.project_id).await?;
    require_bound_repo(&project)?;

    let max_bytes = state.config.storage.max_attachment_bytes;
    let mut file_name = "attachment.bin".to_owned();
    let mut content_type = "application/octet-stream".to_owned();
    let mut payload: Option<Vec<u8>> = None;
    let mut form_kind: Option<String> = None;
    let mut form_pinned: Option<bool> = None;
    let mut form_ttl_days: Option<i64> = None;
    let mut form_forever: Option<bool> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::BadRequest(format!("invalid multipart form: {e}")))?
    {
        let field_name = field.name().map(str::to_owned);
        let has_file_name = field.file_name().is_some();
        match field_name.as_deref() {
            Some("kind") if !has_file_name => {
                let txt = field
                    .text()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("reading kind field: {e}")))?;
                if !txt.trim().is_empty() {
                    form_kind = Some(txt.trim().to_owned());
                }
            }
            Some("pinned") if !has_file_name => {
                let txt = field
                    .text()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("reading pinned field: {e}")))?;
                if let Some(val) = parse_bool_field("pinned", &txt)? {
                    form_pinned = Some(val);
                }
            }
            Some("ttl_days") if !has_file_name => {
                let txt = field
                    .text()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("reading ttl_days field: {e}")))?;
                let trimmed = txt.trim();
                if !trimmed.is_empty() {
                    let days = trimmed.parse::<i64>().map_err(|_| {
                        ApiError::BadRequest(format!("invalid ttl_days: {trimmed:?}"))
                    })?;
                    form_ttl_days = Some(days);
                }
            }
            Some("forever") if !has_file_name => {
                let txt = field
                    .text()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("reading forever field: {e}")))?;
                if let Some(val) = parse_bool_field("forever", &txt)? {
                    form_forever = Some(val);
                }
            }
            _ => {
                if field_name.as_deref() == Some("file") || payload.is_none() {
                    if let Some(name) = field.file_name()
                        && !name.trim().is_empty()
                    {
                        file_name = name
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or("attachment.bin")
                            .to_owned();
                    }
                    if let Some(ct) = field.content_type() {
                        content_type = ct.to_owned();
                    }
                    let bytes = field.bytes().await.map_err(|e| {
                        ApiError::BadRequest(format!("reading multipart field: {e}"))
                    })?;
                    if bytes.len() > max_bytes {
                        return Err(ApiError::PayloadTooLarge(format!(
                            "attachment exceeds limit of {max_bytes} bytes"
                        )));
                    }
                    payload = Some(bytes.to_vec());
                }
            }
        }
    }

    let data = payload.ok_or_else(|| ApiError::BadRequest("missing file field".into()))?;
    let raw_kind = form_kind
        .or(query.kind)
        .unwrap_or_else(|| "attachment".into());
    let kind =
        validate_artifact_kind(&raw_kind).map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let explicit_pinned = form_pinned.or(query.pinned);
    let pinned = match explicit_pinned {
        Some(p) => p,
        None => artifact_kind_auto_pinned(&kind),
    };
    let ttl_days = form_ttl_days.or(query.ttl_days);
    if let Some(d) = ttl_days
        && d < 0
    {
        return Err(ApiError::BadRequest("ttl_days must be >= 0".into()));
    }
    let forever = form_forever.or(query.forever).unwrap_or(false);
    let expires_at = resolve_expires_at(
        &kind,
        pinned,
        ttl_days,
        forever,
        project.artifact_retention_days,
    );
    let plan_id = if ticket.kind == "plan" {
        Some(ticket.id.clone())
    } else {
        ticket.plan_id.clone()
    };

    let stored = state.store.put(&data, &content_type).await?;
    let att = Attachment {
        id: Uuid::now_v7().to_string(),
        ticket_id: ticket.id.clone(),
        project_id: Some(ticket.project_id.clone()),
        plan_id: plan_id.clone(),
        kind,
        filename: file_name,
        content_type,
        size_bytes: stored.size_bytes,
        sha256: stored.sha256,
        storage_backend: stored.backend.to_owned(),
        storage_key: stored.storage_key,
        pinned: if pinned { 1 } else { 0 },
        expires_at,
        state: "active".into(),
        expired_at: None,
        uploaded_by: principal.sub.clone(),
        created_at: now_iso(),
    };

    sqlx::query(concat!(
        "INSERT INTO attachments (id, ticket_id, project_id, plan_id, kind, filename, content_type, ",
        "size_bytes, sha256, storage_backend, storage_key, pinned, expires_at, state, uploaded_by, created_at) ",
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ))
    .bind(&att.id)
    .bind(&att.ticket_id)
    .bind(&att.project_id)
    .bind(&att.plan_id)
    .bind(&att.kind)
    .bind(&att.filename)
    .bind(&att.content_type)
    .bind(att.size_bytes)
    .bind(&att.sha256)
    .bind(&att.storage_backend)
    .bind(&att.storage_key)
    .bind(att.pinned)
    .bind(&att.expires_at)
    .bind(&att.state)
    .bind(&att.uploaded_by)
    .bind(&att.created_at)
    .execute(&state.pool)
    .await?;

    reevaluate_artifact_checks(&state, &ticket.id).await;

    let event_payload = json!({
        "artifact_id": att.id,
        "ticket_key": ticket.key_text,
        "kind": att.kind,
        "filename": att.filename,
        "size_bytes": att.size_bytes,
        "sha256": att.sha256,
        "pinned": att.pinned != 0,
        "expires_at": att.expires_at,
    });
    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "artifact.uploaded",
            event_payload.clone(),
        )
        .await;
    state.emit_and_dispatch(
        "artifact.uploaded",
        Some(ticket.project_id.clone()),
        Some(ticket.project_key.clone()),
        Some(ticket.key_text.clone()),
        &principal.sub,
        event_payload,
    );

    Ok((StatusCode::CREATED, Json(att)))
}

/// Streams an active artifact blob or returns a 410 Gone JSON tombstone for expired artifacts.
pub async fn download_ticket_artifact(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
) -> ApiResult<Response> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let att_id = params
        .get("id")
        .or_else(|| params.get("att_id"))
        .or_else(|| params.get("artifact_id"))
        .ok_or_else(|| ApiError::BadRequest("missing artifact id".into()))?;

    let att: Attachment = if let Some(key) = params.get("key") {
        let ticket = resolve_ticket(&state, key).await?;
        principal.require_project_read(&ticket.project_key)?;
        if !principal.can_view_ticket(&state.pool, &ticket).await {
            return Err(ApiError::Forbidden("ticket is restricted".into()));
        }
        sqlx::query_as("SELECT * FROM attachments WHERE id = ? AND ticket_id = ?")
            .bind(att_id)
            .bind(&ticket.id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("attachment not found".into()))?
    } else {
        let att: Attachment = sqlx::query_as("SELECT * FROM attachments WHERE id = ?")
            .bind(att_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("attachment not found".into()))?;
        let ticket = resolve_ticket(&state, &att.ticket_id).await?;
        principal.require_project_read(&ticket.project_key)?;
        if !principal.can_view_ticket(&state.pool, &ticket).await {
            return Err(ApiError::Forbidden("ticket is restricted".into()));
        }
        att
    };

    if att.state == "expired" {
        return Ok((
            StatusCode::GONE,
            Json(json!({
                "code": "expired",
                "status": "expired",
                "id": att.id,
                "filename": att.filename,
                "sha256": att.sha256,
                "expired_at": att.expired_at,
            })),
        )
            .into_response());
    }
    if att.state != "active" {
        return Err(ApiError::NotFound("attachment not found".into()));
    }

    let bytes = state
        .store
        .get_from_backend(&att.storage_backend, &att.storage_key)
        .await?;
    let safe_name = att.filename.replace(['"', '\r', '\n'], "_");
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, att.content_type)
        .header(
            header::CONTENT_DISPOSITION,
            format!("inline; filename=\"{safe_name}\""),
        )
        .body(Body::from(bytes))
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
pub struct ListTicketArtifactsQuery {
    #[serde(default)]
    pub include_expired: bool,
    #[serde(default)]
    pub kind: Option<String>,
}

/// Lists artifacts attached to a single ticket, optionally filtering by kind and expired tombstones.
pub async fn list_ticket_artifacts(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<ListTicketArtifactsQuery>,
) -> ApiResult<Json<Vec<Attachment>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let ticket = resolve_ticket(&state, &key).await?;
    principal.require_project_read(&ticket.project_key)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let mut qb = QueryBuilder::new("SELECT * FROM attachments WHERE ticket_id = ");
    qb.push_bind(&ticket.id);
    if q.include_expired {
        qb.push(" AND state IN ('active', 'expired')");
    } else {
        qb.push(" AND state = 'active'");
    }
    if let Some(ref raw_kind) = q.kind
        && !raw_kind.trim().is_empty()
    {
        let kind =
            validate_artifact_kind(raw_kind).map_err(|e| ApiError::BadRequest(e.to_string()))?;
        qb.push(" AND kind = ");
        qb.push_bind(kind);
    }
    qb.push(" ORDER BY created_at DESC");

    let rows: Vec<Attachment> = qb.build_query_as().fetch_all(&state.pool).await?;
    Ok(Json(rows))
}

#[derive(Debug, Default, Deserialize)]
pub struct ListProjectArtifactsQuery {
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub include_expired: bool,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Lists project artifacts with ticket metadata, project storage stats, backend, and default retention.
pub async fn list_project_artifacts(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<ListProjectArtifactsQuery>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;

    let plan_filter_id = if let Some(ref plan_ref) = q.plan
        && !plan_ref.trim().is_empty()
    {
        let trimmed = plan_ref.trim();
        let upper = trimmed.to_ascii_uppercase();
        let lower = trimmed.to_ascii_lowercase();
        let resolved: Option<String> = sqlx::query_scalar(
            "SELECT id FROM tickets WHERE project_id = ? \
             AND (upper(key_text) = ? OR id = ? OR lower(plan_slug) = ?) LIMIT 1",
        )
        .bind(&project.id)
        .bind(&upper)
        .bind(trimmed)
        .bind(&lower)
        .fetch_optional(&state.pool)
        .await?;
        match resolved {
            Some(id) => Some(id),
            None => {
                let stats = compute_project_artifact_stats(&state.pool, &project.id).await?;
                return Ok(Json(json!({
                    "items": Vec::<ArtifactWithTicket>::new(),
                    "stats": stats,
                    "storage_backend": state.store.backend_name(),
                    "default_retention_days": project.artifact_retention_days,
                })));
            }
        }
    } else {
        None
    };

    let validated_kind = if let Some(ref raw_kind) = q.kind
        && !raw_kind.trim().is_empty()
    {
        Some(validate_artifact_kind(raw_kind).map_err(|e| ApiError::BadRequest(e.to_string()))?)
    } else {
        None
    };

    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let mut qb = QueryBuilder::new(
        "SELECT a.*, t.key_text AS ticket_key, t.title AS ticket_title, t.kind AS ticket_kind \
         FROM attachments a \
         JOIN tickets t ON t.id = a.ticket_id \
         WHERE COALESCE(a.project_id, t.project_id) = ",
    );
    qb.push_bind(&project.id);
    if q.include_expired {
        qb.push(" AND a.state IN ('active', 'expired')");
    } else {
        qb.push(" AND a.state = 'active'");
    }
    if let Some(ref plan_id) = plan_filter_id {
        qb.push(" AND (a.plan_id = ");
        qb.push_bind(plan_id);
        qb.push(" OR a.ticket_id = ");
        qb.push_bind(plan_id);
        qb.push(" OR t.plan_id = ");
        qb.push_bind(plan_id);
        qb.push(")");
    }
    if let Some(ref kind) = validated_kind {
        qb.push(" AND a.kind = ");
        qb.push_bind(kind);
    }
    qb.push(" ORDER BY a.created_at DESC LIMIT ");
    qb.push_bind(limit);

    let rows: Vec<ArtifactTicketRow> = qb.build_query_as().fetch_all(&state.pool).await?;
    let mut visible_cache: HashMap<String, bool> = HashMap::new();
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let can_view = if let Some(&v) = visible_cache.get(&row.ticket_id) {
            v
        } else {
            let v = match resolve_ticket(&state, &row.ticket_id).await {
                Ok(t) => principal.can_view_ticket(&state.pool, &t).await,
                Err(_) => false,
            };
            visible_cache.insert(row.ticket_id.clone(), v);
            v
        };
        if can_view {
            items.push(ArtifactWithTicket::from(row));
        }
    }
    let stats = compute_project_artifact_stats(&state.pool, &project.id).await?;

    Ok(Json(json!({
        "items": items,
        "stats": stats,
        "storage_backend": state.store.backend_name(),
        "default_retention_days": project.artifact_retention_days,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct ListPlanArtifactsQuery {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub include_expired: bool,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Lists all artifacts across a plan ticket and all tickets scoped to that plan.
pub async fn list_plan_artifacts(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<ListPlanArtifactsQuery>,
) -> ApiResult<Json<Vec<ArtifactWithTicket>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let plan = resolve_plan_ticket(&state, &key).await?;
    principal.require_project_read(&plan.project_key)?;
    if !principal.can_view_ticket(&state.pool, &plan).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let validated_kind = if let Some(ref raw_kind) = q.kind
        && !raw_kind.trim().is_empty()
    {
        Some(validate_artifact_kind(raw_kind).map_err(|e| ApiError::BadRequest(e.to_string()))?)
    } else {
        None
    };

    let limit = q.limit.unwrap_or(500).clamp(1, 2000);
    let mut qb = QueryBuilder::new(
        "SELECT a.*, t.key_text AS ticket_key, t.title AS ticket_title, t.kind AS ticket_kind \
         FROM attachments a \
         JOIN tickets t ON t.id = a.ticket_id \
         WHERE (a.ticket_id = ",
    );
    qb.push_bind(&plan.id);
    qb.push(" OR a.plan_id = ");
    qb.push_bind(&plan.id);
    qb.push(" OR t.plan_id = ");
    qb.push_bind(&plan.id);
    qb.push(")");
    if q.include_expired {
        qb.push(" AND a.state IN ('active', 'expired')");
    } else {
        qb.push(" AND a.state = 'active'");
    }
    if let Some(ref kind) = validated_kind {
        qb.push(" AND a.kind = ");
        qb.push_bind(kind);
    }
    qb.push(" ORDER BY a.created_at DESC LIMIT ");
    qb.push_bind(limit);

    let rows: Vec<ArtifactTicketRow> = qb.build_query_as().fetch_all(&state.pool).await?;
    let mut visible_cache: HashMap<String, bool> = HashMap::new();
    visible_cache.insert(plan.id.clone(), true);
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let can_view = if let Some(&v) = visible_cache.get(&row.ticket_id) {
            v
        } else {
            let v = match resolve_ticket(&state, &row.ticket_id).await {
                Ok(t) => principal.can_view_ticket(&state.pool, &t).await,
                Err(_) => false,
            };
            visible_cache.insert(row.ticket_id.clone(), v);
            v
        };
        if can_view {
            items.push(ArtifactWithTicket::from(row));
        }
    }
    Ok(Json(items))
}

#[derive(Debug, Deserialize)]
pub struct UpdateArtifactBody {
    #[serde(default)]
    pub pinned: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub ttl_days: Option<Option<i64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub expires_at: Option<Option<String>>,
    #[serde(default)]
    pub forever: Option<bool>,
    #[serde(default)]
    pub kind: Option<String>,
}

/// Updates an active artifact's kind, pin status, or expiration policy.
pub async fn update_artifact(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateArtifactBody>,
) -> ApiResult<Json<Attachment>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let att: Attachment = sqlx::query_as("SELECT * FROM attachments WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("attachment not found".into()))?;
    let ticket = resolve_ticket(&state, &att.ticket_id).await?;
    principal.require_project_write(&ticket.project_key)?;
    if !principal.can_view_ticket(&state.pool, &ticket).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }
    let project = resolve_project(&state, &ticket.project_id).await?;

    if att.state == "expired" {
        return Err(ApiError::Gone("cannot update an expired artifact".into()));
    }
    if att.state != "active" {
        return Err(ApiError::NotFound("attachment not found".into()));
    }

    let new_kind = match body.kind.as_deref() {
        Some(raw) => {
            validate_artifact_kind(raw).map_err(|e| ApiError::BadRequest(e.to_string()))?
        }
        None => att.kind.clone(),
    };
    if let Some(Some(days)) = body.ttl_days
        && days < 0
    {
        return Err(ApiError::BadRequest("ttl_days must be >= 0".into()));
    }
    let normalized_expires_at = match body.expires_at {
        Some(Some(ref ts)) => {
            let parsed = DateTime::parse_from_rfc3339(ts).map_err(|_| {
                ApiError::BadRequest(format!("invalid RFC 3339 expires_at: {ts:?}"))
            })?;
            Some(Some(parsed.with_timezone(&Utc).to_rfc3339()))
        }
        Some(None) => Some(None),
        None => None,
    };

    let was_pinned = att.pinned != 0;
    let new_pinned = body.pinned.unwrap_or(was_pinned);
    let new_expires_at = if new_pinned || body.forever == Some(true) {
        None
    } else if let Some(explicit_exp) = normalized_expires_at {
        explicit_exp
    } else if let Some(explicit_ttl) = body.ttl_days {
        match explicit_ttl {
            Some(d) if d > 0 => Some((Utc::now() + Duration::days(d)).to_rfc3339()),
            _ => None,
        }
    } else if (was_pinned && !new_pinned)
        || (body.forever == Some(false) && att.expires_at.is_none())
    {
        resolve_expires_at(
            &new_kind,
            false,
            None,
            false,
            project.artifact_retention_days,
        )
    } else {
        att.expires_at.clone()
    };

    sqlx::query("UPDATE attachments SET kind = ?, pinned = ?, expires_at = ? WHERE id = ?")
        .bind(&new_kind)
        .bind(if new_pinned { 1i64 } else { 0i64 })
        .bind(&new_expires_at)
        .bind(&att.id)
        .execute(&state.pool)
        .await?;

    if new_kind != att.kind {
        reevaluate_artifact_checks(&state, &ticket.id).await;
    }

    let updated: Attachment = sqlx::query_as("SELECT * FROM attachments WHERE id = ?")
        .bind(&att.id)
        .fetch_one(&state.pool)
        .await?;

    let detail = json!({
        "artifact_id": updated.id,
        "ticket_key": ticket.key_text,
        "kind": updated.kind,
        "pinned": updated.pinned != 0,
        "expires_at": updated.expires_at,
    });
    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "artifact.updated",
            detail.clone(),
        )
        .await;
    state.emit_and_dispatch(
        "artifact.updated",
        Some(ticket.project_id.clone()),
        Some(ticket.project_key.clone()),
        Some(ticket.key_text.clone()),
        &principal.sub,
        detail,
    );

    Ok(Json(updated))
}

/// Deletes an artifact record, cleans up unreferenced CAS blobs, and re-evaluates artifact checks.
pub async fn delete_artifact(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let att_id = params
        .get("id")
        .or_else(|| params.get("att_id"))
        .or_else(|| params.get("artifact_id"))
        .ok_or_else(|| ApiError::BadRequest("missing artifact id".into()))?;

    let (ticket, att) = if let Some(key) = params.get("key") {
        let ticket = resolve_ticket(&state, key).await?;
        principal.require_project_write(&ticket.project_key)?;
        if !principal.can_view_ticket(&state.pool, &ticket).await {
            return Err(ApiError::Forbidden("ticket is restricted".into()));
        }
        let att: Attachment =
            sqlx::query_as("SELECT * FROM attachments WHERE id = ? AND ticket_id = ?")
                .bind(att_id)
                .bind(&ticket.id)
                .fetch_optional(&state.pool)
                .await?
                .ok_or_else(|| ApiError::NotFound("attachment not found".into()))?;
        (ticket, att)
    } else {
        let att: Attachment = sqlx::query_as("SELECT * FROM attachments WHERE id = ?")
            .bind(att_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("attachment not found".into()))?;
        let ticket = resolve_ticket(&state, &att.ticket_id).await?;
        principal.require_project_write(&ticket.project_key)?;
        if !principal.can_view_ticket(&state.pool, &ticket).await {
            return Err(ApiError::Forbidden("ticket is restricted".into()));
        }
        (ticket, att)
    };

    sqlx::query("DELETE FROM attachments WHERE id = ?")
        .bind(&att.id)
        .execute(&state.pool)
        .await?;

    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM attachments WHERE storage_backend = ? AND storage_key = ? AND state = 'active'",
    )
    .bind(&att.storage_backend)
    .bind(&att.storage_key)
    .fetch_one(&state.pool)
    .await?;
    if remaining == 0 {
        let _ = state
            .store
            .delete_from_backend(&att.storage_backend, &att.storage_key)
            .await;
    }

    reevaluate_artifact_checks(&state, &ticket.id).await;

    let detail = json!({
        "artifact_id": att.id,
        "ticket_key": ticket.key_text,
        "kind": att.kind,
        "filename": att.filename,
    });
    state
        .record_activity(
            &ticket.project_id,
            Some(&ticket.id),
            &principal.sub,
            "artifact.deleted",
            detail.clone(),
        )
        .await;
    state.emit_and_dispatch(
        "artifact.deleted",
        Some(ticket.project_id.clone()),
        Some(ticket.project_key.clone()),
        Some(ticket.key_text.clone()),
        &principal.sub,
        detail,
    );

    Ok(Json(json!({ "deleted": att.id })))
}

/// Runs an on-demand artifact expiration sweep as an administrator.
pub async fn admin_sweep_artifacts(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<Json<ArtifactSweepReport>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    principal.require_admin()?;
    let report = sweep_expired_artifacts(&state.pool, &state.store).await?;
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_expires_at_respects_pin_forever_and_ttl() {
        assert!(resolve_expires_at("walkthrough", true, Some(30), false, Some(30)).is_none());
        assert!(resolve_expires_at("log", false, Some(30), true, Some(30)).is_none());
        assert!(resolve_expires_at("log", false, None, false, None).is_none());
        assert!(resolve_expires_at("log", false, Some(0), false, Some(30)).is_none());

        let exp_explicit = resolve_expires_at("log", false, Some(7), false, Some(30)).unwrap();
        let parsed = DateTime::parse_from_rfc3339(&exp_explicit).unwrap();
        let diff_days = (parsed.with_timezone(&Utc) - Utc::now()).num_days();
        assert!((6..=7).contains(&diff_days));

        let exp_default = resolve_expires_at("screenshot", false, None, false, Some(30)).unwrap();
        let parsed_def = DateTime::parse_from_rfc3339(&exp_default).unwrap();
        let diff_def = (parsed_def.with_timezone(&Utc) - Utc::now()).num_days();
        assert!((29..=30).contains(&diff_def));
    }
}
