use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::SocketAddr,
};

use axum::{
    Json,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::AuthPrincipal,
    db::models::{
        Attachment, Milestone, Project, TicketRow, TicketSummary, VerificationCheck, WorkflowState,
    },
    domain::{
        git_store::{commit_and_push_project_snapshot, project_has_bound_repo},
        lexorank::rank_between,
        plan_dag::{
            CheckSpec, CompileOptions, PlanDocument, ValidationReport, compile_plan,
            parse_plan_document, validate_plan,
        },
        workflow::check_no_blocks_cycle,
    },
    error::{ApiError, ApiResult},
    server::{
        checks::{evaluate_artifact_checks_for_ticket, upsert_check},
        projects::{require_bound_repo, resolve_project},
        state::{AppState, now_iso},
        tickets::{hydrate_summaries, resolve_ticket},
    },
};

#[derive(Deserialize)]
pub struct PlanPayloadBody {
    #[serde(default)]
    pub raw: Option<String>,
    #[serde(default)]
    pub doc: Option<PlanDocument>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub allow_overlap: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "default_true")]
    pub attach_spec: bool,
}

fn default_true() -> bool {
    true
}

fn extract_plan_doc(body: &PlanPayloadBody) -> ApiResult<(PlanDocument, Option<String>)> {
    if let Some(ref doc) = body.doc {
        let raw = body
            .raw
            .clone()
            .or_else(|| toml::to_string_pretty(doc).ok());
        return Ok((doc.clone(), raw));
    }
    let raw = body
        .raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::BadRequest("either 'raw' or 'doc' plan payload is required".into())
        })?;
    let doc = parse_plan_document(raw, body.format.as_deref())
        .map_err(|e| ApiError::BadRequest(format!("invalid plan document: {e}")))?;
    Ok((doc, Some(raw.to_owned())))
}

fn check_spec_config_json(spec: &CheckSpec) -> String {
    let mut obj = serde_json::Map::new();
    if let Some(ref cmd) = spec.command {
        obj.insert("command".into(), json!(cmd));
    }
    if let Some(ref ak) = spec.artifact_kind {
        obj.insert("artifact_kind".into(), json!(ak));
    }
    if let Some(ref cr) = spec.cast_repo {
        obj.insert("cast_repo".into(), json!(cr));
    }
    if let Some(ref ca) = spec.cast_attr {
        obj.insert("cast_attr".into(), json!(ca));
    }
    Value::Object(obj).to_string()
}

pub async fn resolve_plan_ticket(state: &AppState, key_or_slug: &str) -> ApiResult<TicketRow> {
    if let Ok(t) = resolve_ticket(state, key_or_slug).await {
        if t.kind == "plan" {
            return Ok(t);
        }
        return Err(ApiError::BadRequest(format!(
            "ticket {} has kind {:?}, expected 'plan'",
            t.key_text, t.kind
        )));
    }
    let trimmed = key_or_slug.trim().to_ascii_lowercase();
    sqlx::query_as::<_, TicketRow>(
        "SELECT * FROM tickets WHERE kind = 'plan' AND lower(COALESCE(plan_slug, '')) = ? ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&trimmed)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::NotFound(format!("plan {key_or_slug:?} not found")))
}

async fn resolve_default_state(state: &AppState, project_id: &str) -> ApiResult<WorkflowState> {
    sqlx::query_as::<_, WorkflowState>(
        "SELECT * FROM workflow_states WHERE project_id = ? ORDER BY is_default DESC, position ASC LIMIT 1",
    )
    .bind(project_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::BadRequest("project has no workflow states".into()))
}

pub async fn validate_plan_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<PlanPayloadBody>,
) -> ApiResult<Json<ValidationReport>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;

    let (doc, _) = extract_plan_doc(&body)?;
    let mut report = validate_plan(
        doc.clone(),
        CompileOptions {
            allow_overlap: body.allow_overlap,
        },
    );

    // Check external ticket references exist and are readable by caller.
    let local_ids: BTreeSet<&str> = doc.tasks.iter().map(|t| t.id.as_str()).collect();
    for task in &doc.tasks {
        for dep in &task.depends_on {
            if !local_ids.contains(dep.as_str()) {
                match resolve_ticket(&state, dep).await {
                    Ok(dep_ticket) => {
                        principal.require_project_read(&dep_ticket.project_key)?;
                        if !principal.can_view_ticket(&state.pool, &dep_ticket).await {
                            return Err(ApiError::Forbidden(format!(
                                "external dependency {dep:?} on task {:?} is restricted",
                                task.id
                            )));
                        }
                    }
                    Err(_) => {
                        report.warnings.push(format!(
                            "external dependency {dep:?} on task {:?} does not exist yet",
                            task.id
                        ));
                    }
                }
            }
        }
    }

    Ok(Json(report))
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyPlanDiff {
    pub plan_action: String,
    pub milestones_created: usize,
    pub milestones_updated: usize,
    pub epics_created: usize,
    pub epics_updated: usize,
    pub tasks_created: usize,
    pub tasks_updated: usize,
    pub links_synced: usize,
}

pub async fn apply_plan_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<PlanPayloadBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_write(&project.key)?;
    require_bound_repo(&project)?;

    let (doc, raw_spec) = extract_plan_doc(&body)?;
    if let Some(ref doc_proj) = doc.project
        && !doc_proj.trim().is_empty()
        && !doc_proj.trim().eq_ignore_ascii_case(&project.key)
    {
        return Err(ApiError::BadRequest(format!(
            "plan declares project {doc_proj:?}, but target project is {:?}",
            project.key
        )));
    }

    let compiled = compile_plan(
        doc,
        CompileOptions {
            allow_overlap: body.allow_overlap,
        },
    )
    .map_err(|errs| {
        ApiError::BadRequest(format!("plan validation failed:\n- {}", errs.join("\n- ")))
    })?;

    // Validate read access on all resolved external dependency tickets.
    let local_task_ids: BTreeSet<&str> = compiled.doc.tasks.iter().map(|t| t.id.as_str()).collect();
    let mut external_dep_ids: HashMap<String, String> = HashMap::new();
    for tk in &compiled.doc.tasks {
        for dep in &tk.depends_on {
            if !local_task_ids.contains(dep.as_str())
                && !external_dep_ids.contains_key(dep)
                && let Ok(dep_ticket) = resolve_ticket(&state, dep).await
            {
                principal.require_project_read(&dep_ticket.project_key)?;
                if !principal.can_view_ticket(&state.pool, &dep_ticket).await {
                    return Err(ApiError::Forbidden(format!(
                        "external dependency {dep:?} on task {:?} is restricted",
                        tk.id
                    )));
                }
                external_dep_ids.insert(dep.clone(), dep_ticket.id);
            }
        }
    }

    let existing_plan: Option<TicketRow> = sqlx::query_as(
        "SELECT * FROM tickets WHERE project_id = ? AND kind = 'plan' AND plan_slug = ? LIMIT 1",
    )
    .bind(&project.id)
    .bind(&compiled.doc.plan.slug)
    .fetch_optional(&state.pool)
    .await?;
    if let Some(ref ep) = existing_plan
        && !principal.can_view_ticket(&state.pool, ep).await
    {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let mut diff = ApplyPlanDiff {
        plan_action: if existing_plan.is_some() {
            "update".into()
        } else {
            "create".into()
        },
        milestones_created: 0,
        milestones_updated: 0,
        epics_created: 0,
        epics_updated: 0,
        tasks_created: 0,
        tasks_updated: 0,
        links_synced: 0,
    };

    if body.dry_run {
        for ms in &compiled.doc.milestones {
            let exists: Option<(String,)> = sqlx::query_as(
                "SELECT id FROM milestones WHERE project_id = ? AND lower(name) = lower(?)",
            )
            .bind(&project.id)
            .bind(&ms.name)
            .fetch_optional(&state.pool)
            .await?;
            if exists.is_some() {
                diff.milestones_updated += 1;
            } else {
                diff.milestones_created += 1;
            }
        }
        if let Some(ref ep_plan) = existing_plan {
            let existing_locals: BTreeSet<String> = sqlx::query_scalar(
                "SELECT plan_local_id FROM tickets WHERE plan_id = ? AND plan_local_id IS NOT NULL",
            )
            .bind(&ep_plan.id)
            .fetch_all(&state.pool)
            .await?
            .into_iter()
            .collect();
            for ep in &compiled.doc.epics {
                if existing_locals.contains(&format!("epic:{}", ep.id)) {
                    diff.epics_updated += 1;
                } else {
                    diff.epics_created += 1;
                }
            }
            for tk in &compiled.doc.tasks {
                if existing_locals.contains(&tk.id) {
                    diff.tasks_updated += 1;
                } else {
                    diff.tasks_created += 1;
                }
            }
        } else {
            diff.epics_created = compiled.doc.epics.len();
            diff.tasks_created = compiled.doc.tasks.len();
        }
        return Ok((
            StatusCode::OK,
            Json(json!({
                "dry_run": true,
                "plan_slug": compiled.doc.plan.slug,
                "plan_key": existing_plan.as_ref().map(|p| p.key_text.clone()),
                "diff": diff,
                "waves": compiled.waves,
                "critical_path": compiled.critical_path,
                "max_parallelism": compiled.max_parallelism,
                "warnings": compiled.warnings,
            })),
        ));
    }

    let default_state = resolve_default_state(&state, &project.id).await?;
    let now = now_iso();

    // Upsert Plan ticket.
    let plan_ticket = if let Some(mut ex) = existing_plan {
        ex.title = compiled.doc.plan.title.clone();
        ex.description_md = compiled.doc.plan.spec_md.clone();
        ex.goal_text = Some(compiled.doc.plan.goal.clone());
        ex.updated_at = now.clone();
        sqlx::query(
            "UPDATE tickets SET title = ?, description_md = ?, goal_text = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&ex.title)
        .bind(&ex.description_md)
        .bind(&ex.goal_text)
        .bind(&ex.updated_at)
        .bind(&ex.id)
        .execute(&state.pool)
        .await?;
        ex
    } else {
        insert_managed_ticket(
            &state,
            &project,
            &default_state.id,
            &principal.sub,
            "plan",
            &compiled.doc.plan.title,
            &compiled.doc.plan.spec_md,
            "high",
            None,
            None,
            Some(&compiled.doc.plan.slug),
            None,
            Some(&compiled.doc.plan.goal),
            None,
            None,
            "[]",
            None,
            "[]",
            None,
        )
        .await?
    };

    // Upsert Plan-level checks.
    for chk in &compiled.doc.plan.checks {
        let cfg = check_spec_config_json(chk);
        upsert_check(
            &state.pool,
            &project.id,
            &plan_ticket.id,
            &chk.id,
            &chk.kind,
            &chk.label,
            &cfg,
            chk.required,
        )
        .await?;
    }

    // Upsert Milestones.
    let mut milestone_ids: HashMap<String, String> = HashMap::new();
    for ms in &compiled.doc.milestones {
        let existing: Option<Milestone> = sqlx::query_as(
            "SELECT * FROM milestones WHERE project_id = ? AND lower(name) = lower(?)",
        )
        .bind(&project.id)
        .bind(&ms.name)
        .fetch_optional(&state.pool)
        .await?;
        if let Some(ex) = existing {
            sqlx::query(
                "UPDATE milestones SET description = ?, start_date = ?, target_date = ?, bank_cache = ?, bank_repo = ?, bank_version = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&ms.description)
            .bind(&ms.start_date)
            .bind(&ms.target_date)
            .bind(&ms.bank_cache)
            .bind(&ms.bank_repo)
            .bind(&ms.bank_version)
            .bind(&now)
            .bind(&ex.id)
            .execute(&state.pool)
            .await?;
            milestone_ids.insert(ms.id.clone(), ex.id);
            diff.milestones_updated += 1;
        } else {
            let mid = Uuid::now_v7().to_string();
            sqlx::query(concat!(
                "INSERT INTO milestones (id, project_id, name, description, start_date, target_date, status, bank_cache, bank_repo, bank_version, created_at, updated_at) ",
                "VALUES (?, ?, ?, ?, ?, ?, 'planned', ?, ?, ?, ?, ?)"
            ))
            .bind(&mid)
            .bind(&project.id)
            .bind(&ms.name)
            .bind(&ms.description)
            .bind(&ms.start_date)
            .bind(&ms.target_date)
            .bind(&ms.bank_cache)
            .bind(&ms.bank_repo)
            .bind(&ms.bank_version)
            .bind(&now)
            .bind(&now)
            .execute(&state.pool)
            .await?;
            milestone_ids.insert(ms.id.clone(), mid);
            diff.milestones_created += 1;
        }
    }

    // Upsert Epics.
    let mut epic_ticket_ids: HashMap<String, String> = HashMap::new();
    let mut ticket_key_map: BTreeMap<String, String> = BTreeMap::new();
    for ep in &compiled.doc.epics {
        let local_key = format!("epic:{}", ep.id);
        let ms_id = ep
            .milestone
            .as_deref()
            .and_then(|m| milestone_ids.get(m))
            .cloned();
        let existing: Option<TicketRow> =
            sqlx::query_as("SELECT * FROM tickets WHERE plan_id = ? AND plan_local_id = ? LIMIT 1")
                .bind(&plan_ticket.id)
                .bind(&local_key)
                .fetch_optional(&state.pool)
                .await?;
        let row = if let Some(ex) = existing {
            sqlx::query(
                "UPDATE tickets SET title = ?, description_md = ?, priority = ?, milestone_id = ?, parent_id = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&ep.title)
            .bind(&ep.description)
            .bind(&ep.priority)
            .bind(&ms_id)
            .bind(&plan_ticket.id)
            .bind(&now)
            .bind(&ex.id)
            .execute(&state.pool)
            .await?;
            diff.epics_updated += 1;
            ex
        } else {
            diff.epics_created += 1;
            insert_managed_ticket(
                &state,
                &project,
                &default_state.id,
                &principal.sub,
                "epic",
                &ep.title,
                &ep.description,
                &ep.priority,
                Some(&plan_ticket.id),
                Some(&plan_ticket.id),
                None,
                Some(&local_key),
                None,
                ms_id.as_deref(),
                None,
                "[]",
                None,
                "[]",
                None,
            )
            .await?
        };
        epic_ticket_ids.insert(ep.id.clone(), row.id.clone());
        ticket_key_map.insert(local_key, row.key_text);
    }

    // Upsert Tasks.
    let mut task_ticket_ids: HashMap<String, String> = HashMap::new();
    for tk in &compiled.doc.tasks {
        let wave = compiled.task_wave.get(&tk.id).copied().map(|w| w as i64);
        let parent_id = tk
            .epic
            .as_deref()
            .and_then(|e| epic_ticket_ids.get(e))
            .cloned()
            .unwrap_or_else(|| plan_ticket.id.clone());
        let ms_id = tk
            .milestone
            .as_deref()
            .and_then(|m| milestone_ids.get(m))
            .cloned()
            .or_else(|| {
                tk.epic.as_deref().and_then(|e| {
                    compiled
                        .doc
                        .epics
                        .iter()
                        .find(|ep| ep.id == e)
                        .and_then(|ep| ep.milestone.as_deref())
                        .and_then(|m| milestone_ids.get(m))
                        .cloned()
                })
            });
        let target_files_json =
            serde_json::to_string(&tk.target_files).unwrap_or_else(|_| "[]".into());
        let acceptance_json = serde_json::to_string(&tk.acceptance).unwrap_or_else(|_| "[]".into());
        let existing: Option<TicketRow> =
            sqlx::query_as("SELECT * FROM tickets WHERE plan_id = ? AND plan_local_id = ? LIMIT 1")
                .bind(&plan_ticket.id)
                .bind(&tk.id)
                .fetch_optional(&state.pool)
                .await?;
        let row = if let Some(ex) = existing {
            sqlx::query(concat!(
                "UPDATE tickets SET kind = ?, title = ?, description_md = ?, priority = ?, parent_id = ?, ",
                "milestone_id = ?, wave_index = ?, target_files_json = ?, conflict_group = ?, ",
                "acceptance_json = ?, estimate_points = ?, updated_at = ? WHERE id = ?"
            ))
            .bind(&tk.kind)
            .bind(&tk.title)
            .bind(&tk.description)
            .bind(&tk.priority)
            .bind(&parent_id)
            .bind(&ms_id)
            .bind(wave)
            .bind(&target_files_json)
            .bind(&tk.conflict_group)
            .bind(&acceptance_json)
            .bind(tk.estimate_points)
            .bind(&now)
            .bind(&ex.id)
            .execute(&state.pool)
            .await?;
            diff.tasks_updated += 1;
            ex
        } else {
            diff.tasks_created += 1;
            insert_managed_ticket(
                &state,
                &project,
                &default_state.id,
                &principal.sub,
                &tk.kind,
                &tk.title,
                &tk.description,
                &tk.priority,
                Some(&parent_id),
                Some(&plan_ticket.id),
                None,
                Some(&tk.id),
                None,
                ms_id.as_deref(),
                wave,
                &target_files_json,
                tk.conflict_group.as_deref(),
                &acceptance_json,
                tk.estimate_points,
            )
            .await?
        };

        for label_name in &tk.labels {
            let trimmed = label_name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lid: Option<String> = sqlx::query_scalar(
                "SELECT id FROM labels WHERE (project_id = ? OR project_id IS NULL) AND lower(name) = lower(?) LIMIT 1",
            )
            .bind(&project.id)
            .bind(trimmed)
            .fetch_optional(&state.pool)
            .await?;
            let label_id = if let Some(id) = lid {
                id
            } else {
                let new_id = Uuid::now_v7().to_string();
                let _ = sqlx::query(
                    "INSERT OR IGNORE INTO labels (id, project_id, name, color, description) VALUES (?, ?, ?, '#64748b', '')",
                )
                .bind(&new_id)
                .bind(&project.id)
                .bind(trimmed)
                .execute(&state.pool)
                .await;
                new_id
            };
            let _ = sqlx::query(
                "INSERT OR IGNORE INTO ticket_labels (ticket_id, label_id) VALUES (?, ?)",
            )
            .bind(&row.id)
            .bind(&label_id)
            .execute(&state.pool)
            .await;
        }

        for chk in &tk.checks {
            let cfg = check_spec_config_json(chk);
            upsert_check(
                &state.pool,
                &project.id,
                &row.id,
                &chk.id,
                &chk.kind,
                &chk.label,
                &cfg,
                chk.required,
            )
            .await?;
        }

        task_ticket_ids.insert(tk.id.clone(), row.id.clone());
        ticket_key_map.insert(tk.id.clone(), row.key_text);
    }

    // Sync `blocks` edges in two passes so edge reversals do not trip stale cycle checks.
    let mut desired_by_target: Vec<(String, BTreeSet<String>)> =
        Vec::with_capacity(compiled.doc.tasks.len());
    for tk in &compiled.doc.tasks {
        let Some(target_id) = task_ticket_ids.get(&tk.id) else {
            continue;
        };
        let mut desired_sources: BTreeSet<String> = BTreeSet::new();
        for dep in &tk.depends_on {
            if let Some(id) = task_ticket_ids.get(dep) {
                desired_sources.insert(id.clone());
            } else if let Some(id) = external_dep_ids.get(dep) {
                desired_sources.insert(id.clone());
            }
        }
        desired_by_target.push((target_id.clone(), desired_sources));
    }

    // Pass 1: remove stale plan-internal `blocks` edges before inserting new ones.
    for (target_id, desired_sources) in &desired_by_target {
        let existing_plan_sources: Vec<(String, String)> = sqlx::query_as(
            "SELECT tl.id, tl.source_ticket_id FROM ticket_links tl JOIN tickets st ON st.id = tl.source_ticket_id WHERE tl.target_ticket_id = ? AND tl.kind = 'blocks' AND st.plan_id = ?",
        )
        .bind(target_id)
        .bind(&plan_ticket.id)
        .fetch_all(&state.pool)
        .await?;
        for (link_id, src_id) in existing_plan_sources {
            if !desired_sources.contains(&src_id) {
                let _ = sqlx::query("DELETE FROM ticket_links WHERE id = ?")
                    .bind(&link_id)
                    .execute(&state.pool)
                    .await;
            }
        }
    }

    // Pass 2: verify acyclicity and insert all desired `blocks` edges.
    for (target_id, desired_sources) in &desired_by_target {
        for sid in desired_sources {
            check_no_blocks_cycle(&state.pool, sid, target_id)
                .await
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            let res = sqlx::query(
                "INSERT OR IGNORE INTO ticket_links (id, source_ticket_id, target_ticket_id, kind, created_by, created_at) VALUES (?, ?, ?, 'blocks', ?, ?)",
            )
            .bind(Uuid::now_v7().to_string())
            .bind(sid)
            .bind(target_id)
            .bind(&principal.sub)
            .bind(&now)
            .execute(&state.pool)
            .await?;
            if res.rows_affected() > 0 {
                diff.links_synced += 1;
            }
        }
    }

    // Attach canonical plan spec as an auto-pinned `plan_spec` artifact if changed.
    if body.attach_spec
        && let Some(raw_text) = raw_spec
    {
        let stored = state
            .store
            .put(raw_text.as_bytes(), "text/plain; charset=utf-8")
            .await?;
        let existing_same: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM attachments WHERE ticket_id = ? AND kind = 'plan_spec' AND sha256 = ? AND state = 'active' LIMIT 1",
        )
        .bind(&plan_ticket.id)
        .bind(&stored.sha256)
        .fetch_optional(&state.pool)
        .await?;
        if existing_same.is_none() {
            let att_id = Uuid::now_v7().to_string();
            let filename = format!("{}.plan.toml", compiled.doc.plan.slug);
            let _ = sqlx::query(concat!(
                "INSERT INTO attachments (id, ticket_id, project_id, plan_id, kind, filename, content_type, size_bytes, sha256, storage_backend, storage_key, pinned, expires_at, state, uploaded_by, created_at) ",
                "VALUES (?, ?, ?, ?, 'plan_spec', ?, 'text/plain; charset=utf-8', ?, ?, ?, ?, 1, NULL, 'active', ?, ?)"
            ))
            .bind(&att_id)
            .bind(&plan_ticket.id)
            .bind(&project.id)
            .bind(&plan_ticket.id)
            .bind(&filename)
            .bind(stored.size_bytes)
            .bind(&stored.sha256)
            .bind(stored.backend)
            .bind(&stored.storage_key)
            .bind(&principal.sub)
            .bind(&now)
            .execute(&state.pool)
            .await;
        }
    }

    let _ = evaluate_artifact_checks_for_ticket(&state.pool, &plan_ticket.id).await;

    if project.storage_mode == "git" && project_has_bound_repo(&project) {
        let _ = commit_and_push_project_snapshot(
            &state.pool,
            &state.config.storage.local_dir,
            &state.config.integrations,
            &project,
            &principal.sub,
            &format!("desk: apply plan {}", plan_ticket.key_text),
        )
        .await;
    }

    state
        .record_activity(
            &project.id,
            Some(&plan_ticket.id),
            &principal.sub,
            "plan.applied",
            json!({ "plan_key": plan_ticket.key_text, "diff": diff }),
        )
        .await;
    state.emit_and_dispatch(
        "plan.applied",
        Some(project.id),
        Some(project.key),
        Some(plan_ticket.key_text.clone()),
        &principal.sub,
        json!({ "plan_key": plan_ticket.key_text, "plan_slug": compiled.doc.plan.slug, "diff": diff }),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "dry_run": false,
            "plan_id": plan_ticket.id,
            "plan_key": plan_ticket.key_text,
            "plan_slug": compiled.doc.plan.slug,
            "diff": diff,
            "tickets": ticket_key_map,
            "waves": compiled.waves,
            "critical_path": compiled.critical_path,
            "max_parallelism": compiled.max_parallelism,
            "warnings": compiled.warnings,
        })),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn insert_managed_ticket(
    state: &AppState,
    project: &Project,
    state_id: &str,
    reporter: &str,
    kind: &str,
    title: &str,
    description_md: &str,
    priority: &str,
    parent_id: Option<&str>,
    plan_id: Option<&str>,
    plan_slug: Option<&str>,
    plan_local_id: Option<&str>,
    goal_text: Option<&str>,
    milestone_id: Option<&str>,
    wave_index: Option<i64>,
    target_files_json: &str,
    conflict_group: Option<&str>,
    acceptance_json: &str,
    estimate_points: Option<f64>,
) -> ApiResult<TicketRow> {
    let now = now_iso();
    let mut tx = state.pool.begin().await?;
    let next_num: i64 = sqlx::query_scalar(
        "UPDATE projects SET next_issue_number = next_issue_number + 1, updated_at = ? WHERE id = ? RETURNING next_issue_number - 1",
    )
    .bind(&now)
    .bind(&project.id)
    .fetch_one(&mut *tx)
    .await?;

    let key_text = format!("{}-{next_num}", project.key);
    let id = Uuid::now_v7().to_string();
    let board_rank = rank_between(None, None);
    let row = TicketRow {
        id: id.clone(),
        project_id: project.id.clone(),
        project_key: project.key.clone(),
        number: next_num,
        key_text: key_text.clone(),
        kind: kind.to_owned(),
        title: title.to_owned(),
        description_md: description_md.to_owned(),
        state_id: state_id.to_owned(),
        priority: priority.to_owned(),
        assignee: None,
        reporter: reporter.to_owned(),
        parent_id: parent_id.map(ToOwned::to_owned),
        plan_id: plan_id.map(ToOwned::to_owned),
        plan_slug: plan_slug.map(ToOwned::to_owned),
        plan_local_id: plan_local_id.map(ToOwned::to_owned),
        goal_text: goal_text.map(ToOwned::to_owned),
        wave_index,
        target_files_json: target_files_json.to_owned(),
        conflict_group: conflict_group.map(ToOwned::to_owned),
        acceptance_json: acceptance_json.to_owned(),
        close_reason: None,
        claimed_by: None,
        claim_agent_id: None,
        claim_branch: None,
        claimed_at: None,
        claim_expires_at: None,
        cycle_id: None,
        milestone_id: milestone_id.map(ToOwned::to_owned),
        estimate_points,
        start_date: None,
        due_at: None,
        sla_breach_at: None,
        snoozed_until: None,
        resolution: None,
        original_estimate_minutes: None,
        remaining_estimate_minutes: None,
        security_level: "default".into(),
        board_rank,
        archived_at: None,
        created_at: now.clone(),
        updated_at: now,
        completed_at: None,
    };

    sqlx::query(concat!(
        "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, description_md, ",
        "state_id, priority, reporter, parent_id, plan_id, plan_slug, plan_local_id, goal_text, wave_index, ",
        "target_files_json, conflict_group, acceptance_json, milestone_id, estimate_points, security_level, ",
        "board_rank, created_at, updated_at) ",
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    ))
    .bind(&row.id)
    .bind(&row.project_id)
    .bind(&row.project_key)
    .bind(row.number)
    .bind(&row.key_text)
    .bind(&row.kind)
    .bind(&row.title)
    .bind(&row.description_md)
    .bind(&row.state_id)
    .bind(&row.priority)
    .bind(&row.reporter)
    .bind(&row.parent_id)
    .bind(&row.plan_id)
    .bind(&row.plan_slug)
    .bind(&row.plan_local_id)
    .bind(&row.goal_text)
    .bind(row.wave_index)
    .bind(&row.target_files_json)
    .bind(&row.conflict_group)
    .bind(&row.acceptance_json)
    .bind(&row.milestone_id)
    .bind(row.estimate_points)
    .bind(&row.security_level)
    .bind(&row.board_rank)
    .bind(&row.created_at)
    .bind(&row.updated_at)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(row)
}

async fn compute_plan_metrics_and_waves(
    state: &AppState,
    principal: &AuthPrincipal,
    plan: &TicketRow,
) -> ApiResult<(
    Value,
    Vec<Value>,
    Vec<TicketSummary>,
    Vec<TicketSummary>,
    Vec<Value>,
)> {
    let now = now_iso();
    let all_children: Vec<TicketRow> = sqlx::query_as(
        "SELECT * FROM tickets WHERE plan_id = ? AND archived_at IS NULL ORDER BY COALESCE(wave_index, 999999) ASC, number ASC",
    )
    .bind(&plan.id)
    .fetch_all(&state.pool)
    .await?;

    let mut children = Vec::with_capacity(all_children.len());
    let mut visible_ids: BTreeSet<String> = BTreeSet::new();
    visible_ids.insert(plan.id.clone());
    for c in all_children {
        if principal.can_view_ticket(&state.pool, &c).await {
            visible_ids.insert(c.id.clone());
            children.push(c);
        }
    }

    let summaries = hydrate_summaries(state, children).await?;
    let mut epics = Vec::new();
    let mut tasks = Vec::new();
    for s in summaries {
        if s.ticket.kind == "epic" {
            epics.push(s);
        } else {
            tasks.push(s);
        }
    }

    let task_ids: BTreeSet<String> = tasks.iter().map(|t| t.ticket.id.clone()).collect();
    let mut blockers_by_task: HashMap<String, Vec<String>> = HashMap::new();
    let mut edges: Vec<Value> = Vec::new();
    let mut src_vis_cache: HashMap<String, bool> = HashMap::new();
    if !task_ids.is_empty() {
        let rows: Vec<(String, String, String, String, String, String)> = sqlx::query_as(concat!(
            "SELECT tl.kind, st.id, st.key_text, bws.category, tt.id, tt.key_text ",
            "FROM ticket_links tl ",
            "JOIN tickets st ON st.id = tl.source_ticket_id ",
            "JOIN workflow_states bws ON bws.id = st.state_id ",
            "JOIN tickets tt ON tt.id = tl.target_ticket_id ",
            "WHERE tt.plan_id = ? AND st.archived_at IS NULL AND tt.archived_at IS NULL"
        ))
        .bind(&plan.id)
        .fetch_all(&state.pool)
        .await?;
        for (kind, sid, skey, scat, tid, tkey) in rows {
            if !visible_ids.contains(&tid) {
                continue;
            }
            let src_visible = if visible_ids.contains(&sid) {
                true
            } else if let Some(&v) = src_vis_cache.get(&sid) {
                v
            } else {
                let v = match resolve_ticket(state, &sid).await {
                    Ok(st) => {
                        principal.perm_for_project(&st.project_key).read
                            && principal.can_view_ticket(&state.pool, &st).await
                    }
                    Err(_) => false,
                };
                src_vis_cache.insert(sid.clone(), v);
                v
            };
            if !src_visible {
                continue;
            }
            edges.push(json!({
                "kind": kind,
                "source_id": sid,
                "source_key": skey,
                "source_category": scat,
                "target_id": tid,
                "target_key": tkey,
            }));
            if kind == "blocks" && scat != "completed" && scat != "canceled" {
                blockers_by_task.entry(tid).or_default().push(skey);
            }
        }
    }

    let mut done_tasks = 0usize;
    let mut in_progress_tasks = 0usize;
    let mut blocked_tasks = 0usize;
    let mut ready_tasks = 0usize;
    let mut active_claims = 0usize;

    let mut by_wave: BTreeMap<i64, Vec<Value>> = BTreeMap::new();
    for t in &tasks {
        let blockers = blockers_by_task
            .get(&t.ticket.id)
            .cloned()
            .unwrap_or_default();
        let claimed = t
            .ticket
            .claim_expires_at
            .as_deref()
            .is_some_and(|exp| exp > now.as_str());
        if claimed {
            active_claims += 1;
        }
        let is_done = matches!(t.state_category.as_str(), "completed" | "canceled");
        let is_started = t.state_category == "started";
        let is_blocked = !is_done && !blockers.is_empty();
        let is_ready = matches!(t.state_category.as_str(), "backlog" | "unstarted")
            && !claimed
            && blockers.is_empty();
        if t.state_category == "completed" {
            done_tasks += 1;
        } else if is_started {
            in_progress_tasks += 1;
        }
        if is_blocked {
            blocked_tasks += 1;
        }
        if is_ready {
            ready_tasks += 1;
        }
        let wave_num = t.ticket.wave_index.unwrap_or(1);
        by_wave.entry(wave_num).or_default().push(json!({
            "ticket": t,
            "wave": wave_num,
            "is_ready": is_ready,
            "is_blocked": is_blocked,
            "is_claimed": claimed,
            "blockers": blockers,
        }));
    }

    let waves: Vec<Value> = by_wave
        .into_iter()
        .map(|(wave, items)| {
            let total = items.len();
            let done = items
                .iter()
                .filter(|it| it["ticket"]["state_category"].as_str() == Some("completed"))
                .count();
            let running = items
                .iter()
                .filter(|it| it["is_claimed"].as_bool() == Some(true))
                .count();
            json!({
                "wave": wave,
                "total": total,
                "done": done,
                "running": running,
                "items": items,
            })
        })
        .collect();

    let check_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT ticket_id, status FROM verification_checks WHERE ticket_id = ? OR ticket_id IN (SELECT id FROM tickets WHERE plan_id = ?)",
    )
    .bind(&plan.id)
    .bind(&plan.id)
    .fetch_all(&state.pool)
    .await?;
    let mut checks_total = 0i64;
    let mut checks_passed = 0i64;
    let mut checks_failed = 0i64;
    for (tid, status) in check_rows {
        if visible_ids.contains(&tid) {
            checks_total += 1;
            if status == "pass" {
                checks_passed += 1;
            } else if status == "fail" {
                checks_failed += 1;
            }
        }
    }

    let att_ticket_ids: Vec<String> = sqlx::query_scalar(
        "SELECT ticket_id FROM attachments WHERE (plan_id = ? OR ticket_id = ?) AND state = 'active'",
    )
    .bind(&plan.id)
    .bind(&plan.id)
    .fetch_all(&state.pool)
    .await?;
    let artifacts_count = att_ticket_ids
        .iter()
        .filter(|tid| visible_ids.contains(tid.as_str()))
        .count() as i64;

    let max_parallelism = waves
        .iter()
        .filter_map(|w| w["total"].as_u64())
        .max()
        .unwrap_or(0);

    let metrics = json!({
        "total_epics": epics.len(),
        "total_tasks": tasks.len(),
        "done_tasks": done_tasks,
        "in_progress_tasks": in_progress_tasks,
        "blocked_tasks": blocked_tasks,
        "ready_tasks": ready_tasks,
        "active_claims": active_claims,
        "waves_count": waves.len(),
        "max_parallelism": max_parallelism,
        "checks_total": checks_total,
        "checks_passed": checks_passed,
        "checks_failed": checks_failed,
        "artifacts_count": artifacts_count,
    });

    Ok((metrics, waves, epics, tasks, edges))
}

pub async fn list_plans(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<Value>>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;

    let raw_plan_rows: Vec<TicketRow> = sqlx::query_as(
        "SELECT * FROM tickets WHERE project_id = ? AND kind = 'plan' AND archived_at IS NULL ORDER BY created_at DESC",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;

    let mut plan_rows = Vec::with_capacity(raw_plan_rows.len());
    for row in raw_plan_rows {
        if principal.can_view_ticket(&state.pool, &row).await {
            plan_rows.push(row);
        }
    }

    let summaries = hydrate_summaries(&state, plan_rows.clone()).await?;
    let mut out = Vec::with_capacity(plan_rows.len());
    for (row, summary) in plan_rows.into_iter().zip(summaries) {
        let _ = evaluate_artifact_checks_for_ticket(&state.pool, &row.id).await;
        let (metrics, _, _, _, _) =
            compute_plan_metrics_and_waves(&state, &principal, &row).await?;
        let goal_checks: Vec<VerificationCheck> = sqlx::query_as(
            "SELECT * FROM verification_checks WHERE ticket_id = ? ORDER BY created_at ASC",
        )
        .bind(&row.id)
        .fetch_all(&state.pool)
        .await?;
        out.push(json!({
            "plan": summary,
            "goal_checks": goal_checks,
            "metrics": metrics,
        }));
    }
    Ok(Json(out))
}

pub async fn get_plan(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let plan = resolve_plan_ticket(&state, &key).await?;
    principal.require_project_read(&plan.project_key)?;
    if !principal.can_view_ticket(&state.pool, &plan).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let _ = evaluate_artifact_checks_for_ticket(&state.pool, &plan.id).await;
    let child_artifact_check_tickets: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT vc.ticket_id FROM verification_checks vc \
         JOIN tickets t ON t.id = vc.ticket_id \
         WHERE t.plan_id = ? AND vc.kind = 'artifact_present'",
    )
    .bind(&plan.id)
    .fetch_all(&state.pool)
    .await?;
    for tid in child_artifact_check_tickets {
        let _ = evaluate_artifact_checks_for_ticket(&state.pool, &tid).await;
    }

    let plan_summary = hydrate_summaries(&state, vec![plan.clone()])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::NotFound("plan not found".into()))?;
    let (metrics, waves, epics, tasks, edges) =
        compute_plan_metrics_and_waves(&state, &principal, &plan).await?;

    let mut visible_ticket_ids: BTreeSet<String> = BTreeSet::new();
    visible_ticket_ids.insert(plan.id.clone());
    for e in &epics {
        visible_ticket_ids.insert(e.ticket.id.clone());
    }
    for t in &tasks {
        visible_ticket_ids.insert(t.ticket.id.clone());
    }

    let goal_checks: Vec<VerificationCheck> = sqlx::query_as(
        "SELECT * FROM verification_checks WHERE ticket_id = ? ORDER BY created_at ASC",
    )
    .bind(&plan.id)
    .fetch_all(&state.pool)
    .await?;

    let all_checks: Vec<Value> = sqlx::query_as::<_, (String, String, String, String, String, String, i64, String, Option<String>, Option<String>, Option<String>, Option<String>, String)>(concat!(
        "SELECT vc.id, vc.ticket_id, t.key_text, vc.check_key, vc.kind, vc.label, vc.required, vc.status, ",
        "vc.last_run_at, vc.last_actor, vc.last_output_summary, vc.last_artifact_id, vc.config_json ",
        "FROM verification_checks vc JOIN tickets t ON t.id = vc.ticket_id ",
        "WHERE vc.ticket_id = ? OR t.plan_id = ? ORDER BY t.number ASC, vc.created_at ASC"
    ))
    .bind(&plan.id)
    .bind(&plan.id)
    .fetch_all(&state.pool)
    .await?
    .into_iter()
    .filter(|(_, ticket_id, ..)| visible_ticket_ids.contains(ticket_id))
    .map(|(id, ticket_id, ticket_key, check_key, kind, label, required, status, last_run_at, last_actor, last_output_summary, last_artifact_id, config_json)| {
        json!({
            "id": id,
            "ticket_id": ticket_id,
            "ticket_key": ticket_key,
            "check_key": check_key,
            "kind": kind,
            "label": label,
            "required": required != 0,
            "status": status,
            "last_run_at": last_run_at,
            "last_actor": last_actor,
            "last_output_summary": last_output_summary,
            "last_artifact_id": last_artifact_id,
            "config_json": config_json,
        })
    })
    .collect();

    let milestones: Vec<Milestone> = sqlx::query_as(concat!(
        "SELECT DISTINCT m.* FROM milestones m ",
        "JOIN tickets t ON t.milestone_id = m.id ",
        "WHERE t.plan_id = ? ORDER BY COALESCE(m.target_date, '9999-12-31') ASC, m.name ASC"
    ))
    .bind(&plan.id)
    .fetch_all(&state.pool)
    .await?;

    let raw_artifacts: Vec<Attachment> = sqlx::query_as(
        "SELECT * FROM attachments WHERE plan_id = ? OR ticket_id = ? ORDER BY pinned DESC, created_at DESC",
    )
    .bind(&plan.id)
    .bind(&plan.id)
    .fetch_all(&state.pool)
    .await?;
    let mut att_vis_cache: HashMap<String, bool> = HashMap::new();
    let mut artifacts = Vec::with_capacity(raw_artifacts.len());
    for att in raw_artifacts {
        let can_view = if visible_ticket_ids.contains(&att.ticket_id) {
            true
        } else if let Some(&v) = att_vis_cache.get(&att.ticket_id) {
            v
        } else {
            let v = match resolve_ticket(&state, &att.ticket_id).await {
                Ok(t) => principal.can_view_ticket(&state.pool, &t).await,
                Err(_) => false,
            };
            att_vis_cache.insert(att.ticket_id.clone(), v);
            v
        };
        if can_view {
            artifacts.push(att);
        }
    }

    Ok(Json(json!({
        "plan": plan_summary,
        "goal_checks": goal_checks,
        "checks": all_checks,
        "milestones": milestones,
        "epics": epics,
        "tasks": tasks,
        "links": edges,
        "waves": waves,
        "artifacts": artifacts,
        "metrics": metrics,
    })))
}

pub async fn get_plan_waves(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let plan = resolve_plan_ticket(&state, &key).await?;
    principal.require_project_read(&plan.project_key)?;
    if !principal.can_view_ticket(&state.pool, &plan).await {
        return Err(ApiError::Forbidden("ticket is restricted".into()));
    }

    let (metrics, waves, _, _, edges) =
        compute_plan_metrics_and_waves(&state, &principal, &plan).await?;
    let mut ready_keys = Vec::new();
    let mut blocked_keys = Vec::new();
    let mut active_leases = Vec::new();
    for w in &waves {
        if let Some(items) = w["items"].as_array() {
            for it in items {
                let k = it["ticket"]["key_text"].as_str().unwrap_or("").to_owned();
                if it["is_ready"].as_bool() == Some(true) {
                    ready_keys.push(k.clone());
                }
                if it["is_blocked"].as_bool() == Some(true) {
                    blocked_keys.push(k.clone());
                }
                if it["is_claimed"].as_bool() == Some(true) {
                    active_leases.push(json!({
                        "key": k,
                        "title": it["ticket"]["title"],
                        "claimed_by": it["ticket"]["claimed_by"],
                        "claim_agent_id": it["ticket"]["claim_agent_id"],
                        "claim_branch": it["ticket"]["claim_branch"],
                        "claim_expires_at": it["ticket"]["claim_expires_at"],
                    }));
                }
            }
        }
    }

    Ok(Json(json!({
        "plan_key": plan.key_text,
        "plan_title": plan.title,
        "goal": plan.goal_text,
        "metrics": metrics,
        "waves": waves,
        "links": edges,
        "ready_keys": ready_keys,
        "blocked_keys": blocked_keys,
        "active_leases": active_leases,
    })))
}
