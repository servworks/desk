-- Deterministic plans, multi-agent leases, verification checks, and typed artifacts with TTL retention.

ALTER TABLE projects ADD COLUMN artifact_retention_days INTEGER DEFAULT 30;
ALTER TABLE projects ADD COLUMN require_checks_on_close INTEGER NOT NULL DEFAULT 1;

ALTER TABLE tickets ADD COLUMN plan_id TEXT REFERENCES tickets(id) ON DELETE SET NULL;
ALTER TABLE tickets ADD COLUMN plan_slug TEXT;
ALTER TABLE tickets ADD COLUMN plan_local_id TEXT;
ALTER TABLE tickets ADD COLUMN goal_text TEXT;
ALTER TABLE tickets ADD COLUMN wave_index INTEGER;
ALTER TABLE tickets ADD COLUMN target_files_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE tickets ADD COLUMN conflict_group TEXT;
ALTER TABLE tickets ADD COLUMN acceptance_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE tickets ADD COLUMN close_reason TEXT;
ALTER TABLE tickets ADD COLUMN claimed_by TEXT;
ALTER TABLE tickets ADD COLUMN claim_agent_id TEXT;
ALTER TABLE tickets ADD COLUMN claim_branch TEXT;
ALTER TABLE tickets ADD COLUMN claimed_at TEXT;
ALTER TABLE tickets ADD COLUMN claim_expires_at TEXT;

CREATE INDEX IF NOT EXISTS idx_tickets_plan ON tickets(plan_id, wave_index);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tickets_plan_slug
    ON tickets(project_id, plan_slug)
    WHERE kind = 'plan' AND plan_slug IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_tickets_plan_local_id
    ON tickets(plan_id, plan_local_id)
    WHERE plan_id IS NOT NULL AND plan_local_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tickets_claim_expires ON tickets(claim_expires_at);

CREATE TABLE IF NOT EXISTS verification_checks (
    id TEXT PRIMARY KEY NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    check_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    required INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending',
    last_run_at TEXT,
    last_actor TEXT,
    last_output_summary TEXT,
    last_artifact_id TEXT REFERENCES attachments(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(ticket_id, check_key)
);
CREATE INDEX IF NOT EXISTS idx_verification_checks_ticket ON verification_checks(ticket_id, status);
CREATE INDEX IF NOT EXISTS idx_verification_checks_project ON verification_checks(project_id, kind, status);

ALTER TABLE attachments ADD COLUMN project_id TEXT REFERENCES projects(id) ON DELETE CASCADE;
ALTER TABLE attachments ADD COLUMN plan_id TEXT REFERENCES tickets(id) ON DELETE SET NULL;
ALTER TABLE attachments ADD COLUMN kind TEXT NOT NULL DEFAULT 'attachment';
ALTER TABLE attachments ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;
ALTER TABLE attachments ADD COLUMN expires_at TEXT;
ALTER TABLE attachments ADD COLUMN state TEXT NOT NULL DEFAULT 'active';
ALTER TABLE attachments ADD COLUMN expired_at TEXT;

UPDATE attachments
SET project_id = (SELECT project_id FROM tickets WHERE tickets.id = attachments.ticket_id)
WHERE project_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_attachments_gc ON attachments(state, pinned, expires_at);
CREATE INDEX IF NOT EXISTS idx_attachments_plan ON attachments(plan_id, kind);
CREATE INDEX IF NOT EXISTS idx_attachments_project ON attachments(project_id, kind, state);
