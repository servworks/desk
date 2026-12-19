use std::{collections::BTreeMap, net::SocketAddr};

use axum::{
    Json,
    extract::{ConnectInfo, Path, Query, State},
    http::HeaderMap,
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::{
    db::models::{Cycle, CycleSnapshot},
    error::{ApiError, ApiResult},
    server::{projects::resolve_project, state::AppState},
};

/// Records today's snapshot for every active cycle in SQLite (idempotent per day).
pub async fn record_daily_cycle_snapshots(pool: &SqlitePool) -> usize {
    let active_cycles: Vec<Cycle> = sqlx::query_as("SELECT * FROM cycles WHERE status = 'active'")
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    let today = Utc::now().format("%Y-%m-%d").to_string();
    let mut recorded = 0;

    for c in active_cycles {
        let stats: Result<(i64, i64, i64, f64, f64), _> = sqlx::query_as(concat!(
            "SELECT COUNT(*), ",
            "COALESCE(SUM(CASE WHEN ws.category = 'completed' THEN 1 ELSE 0 END), 0), ",
            "COALESCE(SUM(CASE WHEN ws.category = 'started' THEN 1 ELSE 0 END), 0), ",
            "CAST(COALESCE(SUM(COALESCE(t.estimate_points, 0.0)), 0.0) AS REAL), ",
            "CAST(COALESCE(SUM(CASE WHEN ws.category = 'completed' THEN COALESCE(t.estimate_points, 0.0) ELSE 0.0 END), 0.0) AS REAL) ",
            "FROM tickets t JOIN workflow_states ws ON ws.id = t.state_id ",
            "WHERE t.cycle_id = ? AND t.archived_at IS NULL"
        ))
        .bind(&c.id)
        .fetch_one(pool)
        .await;
        if let Ok((total_c, done_c, inprog_c, total_p, done_p)) = stats {
            let _ = sqlx::query(concat!(
                "INSERT INTO cycle_snapshots (id, cycle_id, snapshot_date, total_count, done_count, in_progress_count, total_points, done_points) ",
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ",
                "ON CONFLICT(cycle_id, snapshot_date) DO UPDATE SET ",
                "total_count = excluded.total_count, done_count = excluded.done_count, in_progress_count = excluded.in_progress_count, ",
                "total_points = excluded.total_points, done_points = excluded.done_points"
            ))
            .bind(Uuid::now_v7().to_string())
            .bind(&c.id)
            .bind(&today)
            .bind(total_c)
            .bind(done_c)
            .bind(inprog_c)
            .bind(total_p)
            .bind(done_p)
            .execute(pool)
            .await;
            recorded += 1;
        }
    }
    recorded
}

#[derive(Deserialize)]
pub struct CycleReportQuery {
    #[serde(default)]
    pub cycle_id: Option<String>,
}

async fn pick_cycle(
    state: &AppState,
    project_id: &str,
    cycle_id: Option<&str>,
) -> ApiResult<Cycle> {
    if let Some(cid) = cycle_id.filter(|s| !s.trim().is_empty()) {
        return sqlx::query_as("SELECT * FROM cycles WHERE id = ? AND project_id = ?")
            .bind(cid)
            .bind(project_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| ApiError::NotFound("cycle not found".into()));
    }
    sqlx::query_as(
        "SELECT * FROM cycles WHERE project_id = ? ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'upcoming' THEN 1 ELSE 2 END, number DESC LIMIT 1",
    )
    .bind(project_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::NotFound("project has no cycles".into()))
}

async fn load_cycle_series(state: &AppState, cycle: &Cycle) -> ApiResult<Vec<CycleSnapshot>> {
    let _ = record_daily_cycle_snapshots(&state.pool).await;
    let mut rows: Vec<CycleSnapshot> = sqlx::query_as(
        "SELECT * FROM cycle_snapshots WHERE cycle_id = ? ORDER BY snapshot_date ASC",
    )
    .bind(&cycle.id)
    .fetch_all(&state.pool)
    .await?;

    if rows.is_empty() {
        let (total_c, done_c, inprog_c, total_p, done_p): (i64, i64, i64, f64, f64) =
            sqlx::query_as(concat!(
                "SELECT COUNT(*), ",
                "COALESCE(SUM(CASE WHEN ws.category = 'completed' THEN 1 ELSE 0 END), 0), ",
                "COALESCE(SUM(CASE WHEN ws.category = 'started' THEN 1 ELSE 0 END), 0), ",
                "CAST(COALESCE(SUM(COALESCE(t.estimate_points, 0.0)), 0.0) AS REAL), ",
                "CAST(COALESCE(SUM(CASE WHEN ws.category = 'completed' THEN COALESCE(t.estimate_points, 0.0) ELSE 0.0 END), 0.0) AS REAL) ",
                "FROM tickets t JOIN workflow_states ws ON ws.id = t.state_id ",
                "WHERE t.cycle_id = ? AND t.archived_at IS NULL"
            ))
            .bind(&cycle.id)
            .fetch_one(&state.pool)
            .await?;
        rows.push(CycleSnapshot {
            id: "live".into(),
            cycle_id: cycle.id.clone(),
            snapshot_date: Utc::now().format("%Y-%m-%d").to_string(),
            total_count: total_c,
            done_count: done_c,
            in_progress_count: inprog_c,
            total_points: total_p,
            done_points: done_p,
        });
    }
    Ok(rows)
}

pub async fn report_burndown(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<CycleReportQuery>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let cycle = pick_cycle(&state, &project.id, q.cycle_id.as_deref()).await?;
    let series = load_cycle_series(&state, &cycle).await?;

    let start_total = series.first().map(|s| s.total_count).unwrap_or(0) as f64;
    let start_pts = series.first().map(|s| s.total_points).unwrap_or(0.0);
    let n = series.len().max(1) as f64;
    let points: Vec<Value> = series
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let frac = if series.len() <= 1 {
                0.0
            } else {
                i as f64 / (n - 1.0)
            };
            json!({
                "date": s.snapshot_date,
                "remaining_count": (s.total_count - s.done_count).max(0),
                "remaining_points": (s.total_points - s.done_points).max(0.0),
                "ideal_count": (start_total * (1.0 - frac)).max(0.0),
                "ideal_points": (start_pts * (1.0 - frac)).max(0.0),
                "total_count": s.total_count,
                "done_count": s.done_count,
            })
        })
        .collect();

    Ok(Json(json!({
        "cycle": cycle,
        "points": points,
    })))
}

pub async fn report_burnup(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<CycleReportQuery>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let cycle = pick_cycle(&state, &project.id, q.cycle_id.as_deref()).await?;
    let series = load_cycle_series(&state, &cycle).await?;

    let points: Vec<Value> = series
        .iter()
        .map(|s| {
            json!({
                "date": s.snapshot_date,
                "scope_count": s.total_count,
                "completed_count": s.done_count,
                "scope_points": s.total_points,
                "completed_points": s.done_points,
            })
        })
        .collect();

    Ok(Json(json!({
        "cycle": cycle,
        "points": points,
    })))
}

pub async fn report_velocity(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let cycles: Vec<Cycle> =
        sqlx::query_as("SELECT * FROM cycles WHERE project_id = ? ORDER BY number DESC LIMIT 10")
            .bind(&project.id)
            .fetch_all(&state.pool)
            .await?;

    let mut bars = Vec::with_capacity(cycles.len());
    for c in cycles.into_iter().rev() {
        let (total_c, done_c, total_p, done_p): (i64, i64, f64, f64) = sqlx::query_as(concat!(
            "SELECT COUNT(*), ",
            "COALESCE(SUM(CASE WHEN ws.category = 'completed' THEN 1 ELSE 0 END), 0), ",
            "CAST(COALESCE(SUM(COALESCE(t.estimate_points, 0.0)), 0.0) AS REAL), ",
            "CAST(COALESCE(SUM(CASE WHEN ws.category = 'completed' THEN COALESCE(t.estimate_points, 0.0) ELSE 0.0 END), 0.0) AS REAL) ",
            "FROM tickets t JOIN workflow_states ws ON ws.id = t.state_id ",
            "WHERE t.cycle_id = ? AND t.archived_at IS NULL"
        ))
        .bind(&c.id)
        .fetch_one(&state.pool)
        .await?;
        let completed_count = if c.status == "completed" && c.completed_count > done_c {
            c.completed_count
        } else {
            done_c
        };
        let completed_points = if c.status == "completed" && c.completed_points > done_p {
            c.completed_points
        } else {
            done_p
        };
        bars.push(json!({
            "cycle_id": c.id,
            "number": c.number,
            "name": c.name,
            "status": c.status,
            "committed_count": total_c.max(completed_count),
            "completed_count": completed_count,
            "committed_points": total_p.max(completed_points),
            "completed_points": completed_points,
        }));
    }
    let avg_pts = if bars.is_empty() {
        0.0
    } else {
        bars.iter()
            .filter_map(|b| b["completed_points"].as_f64())
            .sum::<f64>()
            / bars.len() as f64
    };
    Ok(Json(json!({
        "project": project.key,
        "average_points": avg_pts,
        "cycles": bars,
    })))
}

#[derive(Deserialize)]
pub struct DaysQuery {
    #[serde(default = "default_days")]
    pub days: i64,
}

fn default_days() -> i64 {
    30
}

pub async fn report_cfd(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<DaysQuery>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let days = q.days.clamp(7, 180);
    let today = Utc::now().date_naive();

    let tickets: Vec<(String, String, Option<String>, String)> = sqlx::query_as(concat!(
        "SELECT t.id, t.created_at, t.completed_at, ws.category ",
        "FROM tickets t JOIN workflow_states ws ON ws.id = t.state_id ",
        "WHERE t.project_id = ? AND t.archived_at IS NULL"
    ))
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;

    let transitions: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT ticket_id, to_category, transitioned_at FROM state_transitions_log WHERE project_id = ? ORDER BY transitioned_at ASC",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;

    let mut trans_by_ticket: BTreeMap<String, Vec<(NaiveDate, String)>> = BTreeMap::new();
    for (tid, cat, ts) in transitions {
        if let Ok(dt) = DateTime::parse_from_rfc3339(&ts) {
            trans_by_ticket
                .entry(tid)
                .or_default()
                .push((dt.date_naive(), cat));
        }
    }

    let mut series = Vec::new();
    for offset in (0..days).rev() {
        let day = today - Duration::days(offset);
        let mut counts = BTreeMap::from([
            ("triage", 0i64),
            ("backlog", 0i64),
            ("unstarted", 0i64),
            ("started", 0i64),
            ("completed", 0i64),
            ("canceled", 0i64),
        ]);
        for (tid, created, _completed, current_cat) in &tickets {
            let Ok(cdt) = DateTime::parse_from_rfc3339(created) else {
                continue;
            };
            if cdt.date_naive() > day {
                continue;
            }
            let cat = trans_by_ticket
                .get(tid)
                .and_then(|hist| {
                    hist.iter()
                        .rfind(|(d, _)| *d <= day)
                        .map(|(_, c)| c.as_str())
                })
                .unwrap_or(current_cat.as_str());
            if let Some(slot) = counts.get_mut(cat) {
                *slot += 1;
            }
        }
        series.push(json!({
            "date": day.format("%Y-%m-%d").to_string(),
            "triage": counts["triage"],
            "backlog": counts["backlog"],
            "unstarted": counts["unstarted"],
            "started": counts["started"],
            "completed": counts["completed"],
            "canceled": counts["canceled"],
        }));
    }

    Ok(Json(json!({
        "project": project.key,
        "days": days,
        "series": series,
    })))
}

pub async fn report_cycle_time(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<DaysQuery>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let days = q.days.clamp(7, 365);
    let since = (Utc::now() - Duration::days(days)).to_rfc3339();

    let completed: Vec<(String, String, String, String, String)> = sqlx::query_as(concat!(
        "SELECT id, key_text, title, created_at, completed_at FROM tickets ",
        "WHERE project_id = ? AND completed_at IS NOT NULL AND completed_at >= ? ",
        "ORDER BY completed_at ASC"
    ))
    .bind(&project.id)
    .bind(&since)
    .fetch_all(&state.pool)
    .await?;

    let mut samples = Vec::new();
    let mut lead_hours_all = Vec::new();
    let mut cycle_hours_all = Vec::new();

    for (tid, key_text, title, created_at, completed_at) in completed {
        let Ok(c_dt) = DateTime::parse_from_rfc3339(&created_at) else {
            continue;
        };
        let Ok(done_dt) = DateTime::parse_from_rfc3339(&completed_at) else {
            continue;
        };
        let first_started: Option<String> = sqlx::query_scalar(
            "SELECT transitioned_at FROM state_transitions_log WHERE ticket_id = ? AND to_category = 'started' ORDER BY transitioned_at ASC LIMIT 1",
        )
        .bind(&tid)
        .fetch_optional(&state.pool)
        .await?;

        let lead_hrs = ((done_dt - c_dt).num_minutes().max(0) as f64) / 60.0;
        let cycle_hrs = first_started
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|st| ((done_dt - st).num_minutes().max(0) as f64) / 60.0)
            .unwrap_or(lead_hrs);

        lead_hours_all.push(lead_hrs);
        cycle_hours_all.push(cycle_hrs);
        samples.push(json!({
            "key": key_text,
            "title": title,
            "completed_at": completed_at,
            "lead_hours": lead_hrs,
            "cycle_hours": cycle_hrs,
        }));
    }

    Ok(Json(json!({
        "project": project.key,
        "days": days,
        "count": samples.len(),
        "lead_p50_hours": percentile(&mut lead_hours_all, 0.50),
        "lead_p85_hours": percentile(&mut lead_hours_all, 0.85),
        "cycle_p50_hours": percentile(&mut cycle_hours_all, 0.50),
        "cycle_p85_hours": percentile(&mut cycle_hours_all, 0.85),
        "samples": samples,
    })))
}

fn percentile(vals: &mut [f64], p: f64) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let idx = ((vals.len() - 1) as f64 * p).round() as usize;
    vals[idx.min(vals.len() - 1)]
}

pub async fn report_created_vs_resolved(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<DaysQuery>,
) -> ApiResult<Json<Value>> {
    let principal = state.authenticate(&headers, Some(peer)).await?;
    let project = resolve_project(&state, &key).await?;
    principal.require_project_read(&project.key)?;
    let days = q.days.clamp(7, 180);
    let today = Utc::now().date_naive();

    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT created_at, completed_at FROM tickets WHERE project_id = ? AND archived_at IS NULL",
    )
    .bind(&project.id)
    .fetch_all(&state.pool)
    .await?;

    let mut created_by_day: BTreeMap<NaiveDate, i64> = BTreeMap::new();
    let mut resolved_by_day: BTreeMap<NaiveDate, i64> = BTreeMap::new();
    for (cr, comp) in rows {
        if let Ok(dt) = DateTime::parse_from_rfc3339(&cr) {
            *created_by_day.entry(dt.date_naive()).or_default() += 1;
        }
        if let Some(c) = comp
            && let Ok(dt) = DateTime::parse_from_rfc3339(&c)
        {
            *resolved_by_day.entry(dt.date_naive()).or_default() += 1;
        }
    }

    let mut series = Vec::new();
    for offset in (0..days).rev() {
        let d = today - Duration::days(offset);
        series.push(json!({
            "date": d.format("%Y-%m-%d").to_string(),
            "created": created_by_day.get(&d).copied().unwrap_or(0),
            "resolved": resolved_by_day.get(&d).copied().unwrap_or(0),
        }));
    }
    Ok(Json(json!({
        "project": project.key,
        "days": days,
        "series": series,
    })))
}
