use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqlitePool;

use crate::storage::AttachmentStore;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactSweepReport {
    pub marked_expired: usize,
    pub deleted_blobs: usize,
    pub kept_shared_blobs: usize,
    pub swept_at: String,
}

/// Marks expired unpinned artifacts as tombstones and deletes unreferenced CAS blobs.
pub async fn sweep_expired_artifacts(
    pool: &SqlitePool,
    store: &AttachmentStore,
) -> Result<ArtifactSweepReport> {
    let now = Utc::now().to_rfc3339();
    let expired: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, ticket_id, storage_backend, storage_key FROM attachments \
         WHERE state = 'active' AND pinned = 0 AND expires_at IS NOT NULL AND expires_at <= ?",
    )
    .bind(&now)
    .fetch_all(pool)
    .await?;

    let mut marked_expired = 0usize;
    let mut candidate_keys = BTreeSet::new();
    let mut affected_tickets = BTreeSet::new();
    for (id, ticket_id, storage_backend, storage_key) in expired {
        let res = sqlx::query(
            "UPDATE attachments SET state = 'expired', expired_at = ? \
             WHERE id = ? AND state = 'active' AND pinned = 0",
        )
        .bind(&now)
        .bind(&id)
        .execute(pool)
        .await?;
        if res.rows_affected() > 0 {
            marked_expired += res.rows_affected() as usize;
            candidate_keys.insert((storage_backend, storage_key));
            affected_tickets.insert(ticket_id);
        }
    }

    for ticket_id in affected_tickets {
        let _ = crate::server::checks::evaluate_artifact_checks_for_ticket(pool, &ticket_id).await;
    }

    let mut deleted_blobs = 0usize;
    let mut kept_shared_blobs = 0usize;
    for (storage_backend, storage_key) in candidate_keys {
        let active_refs: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM attachments WHERE storage_backend = ? AND storage_key = ? AND state = 'active'",
        )
        .bind(&storage_backend)
        .bind(&storage_key)
        .fetch_one(pool)
        .await?;
        if active_refs == 0 {
            if let Err(err) = store
                .delete_from_backend(&storage_backend, &storage_key)
                .await
            {
                tracing::warn!(%err, storage_backend, storage_key, "failed to delete expired artifact blob");
            } else {
                deleted_blobs += 1;
            }
        } else {
            kept_shared_blobs += 1;
        }
    }

    Ok(ArtifactSweepReport {
        marked_expired,
        deleted_blobs,
        kept_shared_blobs,
        swept_at: now,
    })
}

/// Computes active/expired/pinned counts, active byte usage, and per-kind totals for a project.
pub async fn compute_project_artifact_stats(pool: &SqlitePool, project_id: &str) -> Result<Value> {
    let rows: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT a.kind, a.state, a.pinned, a.size_bytes \
         FROM attachments a \
         JOIN tickets t ON t.id = a.ticket_id \
         WHERE COALESCE(a.project_id, t.project_id) = ?",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;

    let mut active_count = 0i64;
    let mut expired_count = 0i64;
    let mut pinned_count = 0i64;
    let mut total_bytes = 0i64;
    let mut by_kind: BTreeMap<String, i64> = BTreeMap::new();

    for (kind, state, pinned, size_bytes) in rows {
        match state.as_str() {
            "active" => {
                active_count += 1;
                if pinned != 0 {
                    pinned_count += 1;
                }
                total_bytes += size_bytes.max(0);
                *by_kind.entry(kind).or_insert(0) += 1;
            }
            "expired" => {
                expired_count += 1;
            }
            _ => {}
        }
    }

    Ok(json!({
        "active_count": active_count,
        "expired_count": expired_count,
        "pinned_count": pinned_count,
        "total_bytes": total_bytes,
        "by_kind": by_kind,
    }))
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::{config::DatabaseConfig, db::connect_sqlite};

    async fn seed_ticket(pool: &SqlitePool) -> (String, String) {
        let now = Utc::now().to_rfc3339();
        let pid = "proj-gc-1".to_owned();
        let sid = "state-gc-1".to_owned();
        let tid = "ticket-gc-1".to_owned();
        sqlx::query(
            "INSERT INTO projects (id, key, name, created_at, updated_at) VALUES (?, 'GCT', 'GC Test', ?, ?)",
        )
        .bind(&pid)
        .bind(&now)
        .bind(&now)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO workflow_states (id, project_id, name, slug, category, position, is_default) \
             VALUES (?, ?, 'Todo', 'todo', 'unstarted', 0, 1)",
        )
        .bind(&sid)
        .bind(&pid)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, state_id, priority, reporter, created_at, updated_at) \
             VALUES (?, ?, 'GCT', 1, 'GCT-1', 'task', 'Test', ?, 'medium', 'tester', ?, ?)",
        )
        .bind(&tid)
        .bind(&pid)
        .bind(&sid)
        .bind(&now)
        .bind(&now)
        .execute(pool)
        .await
        .unwrap();
        (pid, tid)
    }

    #[tokio::test]
    async fn sweep_expires_unpinned_and_respects_cas_refcount() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("gc.db");
        let pool = connect_sqlite(&DatabaseConfig {
            url: db_path.display().to_string(),
            max_connections: 2,
        })
        .await
        .unwrap();
        let store = AttachmentStore::Local {
            dir: tmp.path().join("blobs"),
        };
        let (pid, tid) = seed_ticket(&pool).await;

        let now = Utc::now();
        let past = (now - Duration::hours(2)).to_rfc3339();
        let future = (now + Duration::days(10)).to_rfc3339();
        let created = now.to_rfc3339();

        let unique_blob = store.put(b"unique-expired", "text/plain").await.unwrap();
        let shared_blob = store.put(b"shared-payload", "text/plain").await.unwrap();
        let pinned_blob = store
            .put(b"pinned-walkthrough", "text/markdown")
            .await
            .unwrap();

        let insert_att = |id: &str,
                          kind: &str,
                          blob: &crate::storage::StoredObject,
                          pinned: i64,
                          expires: Option<&str>| {
            sqlx::query(
                "INSERT INTO attachments (id, ticket_id, project_id, kind, filename, content_type, size_bytes, sha256, storage_backend, storage_key, pinned, expires_at, state, uploaded_by, created_at) \
                 VALUES (?, ?, ?, ?, ?, 'text/plain', ?, ?, 'local', ?, ?, ?, 'active', 'tester', ?)",
            )
            .bind(id.to_owned())
            .bind(tid.clone())
            .bind(pid.clone())
            .bind(kind.to_owned())
            .bind(format!("{id}.txt"))
            .bind(blob.size_bytes)
            .bind(blob.sha256.clone())
            .bind(blob.storage_key.clone())
            .bind(pinned)
            .bind(expires.map(str::to_owned))
            .bind(created.clone())
        };

        insert_att("a-unique-exp", "log", &unique_blob, 0, Some(&past))
            .execute(&pool)
            .await
            .unwrap();
        insert_att("a-shared-exp", "diff", &shared_blob, 0, Some(&past))
            .execute(&pool)
            .await
            .unwrap();
        insert_att("a-shared-live", "diff", &shared_blob, 0, Some(&future))
            .execute(&pool)
            .await
            .unwrap();
        insert_att("a-pinned-past", "walkthrough", &pinned_blob, 1, Some(&past))
            .execute(&pool)
            .await
            .unwrap();

        let report = sweep_expired_artifacts(&pool, &store).await.unwrap();
        assert_eq!(report.marked_expired, 2);
        assert_eq!(report.deleted_blobs, 1);
        assert_eq!(report.kept_shared_blobs, 1);

        assert!(store.get(&unique_blob.storage_key).await.is_err());
        assert!(store.get(&shared_blob.storage_key).await.is_ok());
        assert!(store.get(&pinned_blob.storage_key).await.is_ok());

        let stats = compute_project_artifact_stats(&pool, &pid).await.unwrap();
        assert_eq!(stats["active_count"], 2);
        assert_eq!(stats["expired_count"], 2);
        assert_eq!(stats["pinned_count"], 1);
        assert_eq!(
            stats["total_bytes"],
            shared_blob.size_bytes + pinned_blob.size_bytes
        );
        assert_eq!(stats["by_kind"]["diff"], 1);
        assert_eq!(stats["by_kind"]["walkthrough"], 1);
    }
}
