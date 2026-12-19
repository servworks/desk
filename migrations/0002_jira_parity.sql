-- Desk Jira-parity SQLite schema migration (WAL + FTS5, SQLite-only).

ALTER TABLE projects ADD COLUMN enforce_transitions INTEGER NOT NULL DEFAULT 0;

ALTER TABLE milestones ADD COLUMN start_date TEXT;

ALTER TABLE tickets ADD COLUMN start_date TEXT;
ALTER TABLE tickets ADD COLUMN resolution TEXT;
ALTER TABLE tickets ADD COLUMN original_estimate_minutes INTEGER;
ALTER TABLE tickets ADD COLUMN remaining_estimate_minutes INTEGER;
ALTER TABLE tickets ADD COLUMN security_level TEXT NOT NULL DEFAULT 'default';

CREATE TABLE IF NOT EXISTS workflow_transitions (
    id TEXT PRIMARY KEY NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    from_state_id TEXT REFERENCES workflow_states(id) ON DELETE CASCADE,
    to_state_id TEXT NOT NULL REFERENCES workflow_states(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    conditions_json TEXT NOT NULL DEFAULT '{}',
    validators_json TEXT NOT NULL DEFAULT '{}',
    post_functions_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_workflow_transitions_project
    ON workflow_transitions(project_id, from_state_id, to_state_id);

CREATE TABLE IF NOT EXISTS cycle_snapshots (
    id TEXT PRIMARY KEY NOT NULL,
    cycle_id TEXT NOT NULL REFERENCES cycles(id) ON DELETE CASCADE,
    snapshot_date TEXT NOT NULL,
    total_count INTEGER NOT NULL DEFAULT 0,
    done_count INTEGER NOT NULL DEFAULT 0,
    in_progress_count INTEGER NOT NULL DEFAULT 0,
    total_points REAL NOT NULL DEFAULT 0.0,
    done_points REAL NOT NULL DEFAULT 0.0,
    UNIQUE(cycle_id, snapshot_date)
);
CREATE INDEX IF NOT EXISTS idx_cycle_snapshots_cycle ON cycle_snapshots(cycle_id, snapshot_date);

CREATE TABLE IF NOT EXISTS state_transitions_log (
    id TEXT PRIMARY KEY NOT NULL,
    ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    from_state_id TEXT,
    to_state_id TEXT NOT NULL,
    from_slug TEXT NOT NULL DEFAULT '',
    to_slug TEXT NOT NULL DEFAULT '',
    from_category TEXT NOT NULL DEFAULT '',
    to_category TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL,
    transitioned_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_state_transitions_ticket ON state_transitions_log(ticket_id, transitioned_at);
CREATE INDEX IF NOT EXISTS idx_state_transitions_project ON state_transitions_log(project_id, transitioned_at);

CREATE TABLE IF NOT EXISTS components (
    id TEXT PRIMARY KEY NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    lead TEXT,
    default_assignee_mode TEXT NOT NULL DEFAULT 'project_default',
    created_at TEXT NOT NULL,
    UNIQUE(project_id, name)
);

CREATE TABLE IF NOT EXISTS ticket_components (
    ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    component_id TEXT NOT NULL REFERENCES components(id) ON DELETE CASCADE,
    PRIMARY KEY (ticket_id, component_id)
);

CREATE TABLE IF NOT EXISTS ticket_versions (
    ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    milestone_id TEXT NOT NULL REFERENCES milestones(id) ON DELETE CASCADE,
    relation TEXT NOT NULL DEFAULT 'fix',
    PRIMARY KEY (ticket_id, milestone_id, relation)
);

CREATE TABLE IF NOT EXISTS ticket_key_aliases (
    old_key TEXT PRIMARY KEY NOT NULL,
    ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    moved_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ticket_key_aliases_ticket ON ticket_key_aliases(ticket_id);

CREATE TABLE IF NOT EXISTS project_members (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    principal TEXT NOT NULL,
    principal_kind TEXT NOT NULL DEFAULT 'user',
    role TEXT NOT NULL DEFAULT 'member',
    created_at TEXT NOT NULL,
    PRIMARY KEY (project_id, principal, principal_kind)
);

CREATE TABLE IF NOT EXISTS ticket_security_acl (
    ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    principal TEXT NOT NULL,
    principal_kind TEXT NOT NULL DEFAULT 'user',
    PRIMARY KEY (ticket_id, principal, principal_kind)
);

CREATE TABLE IF NOT EXISTS sla_policies (
    id TEXT PRIMARY KEY NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    match_dql TEXT NOT NULL DEFAULT '',
    first_response_mins INTEGER,
    resolution_mins INTEGER,
    pause_categories_json TEXT NOT NULL DEFAULT '["triage","canceled"]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE(project_id, name)
);

CREATE TABLE IF NOT EXISTS ticket_sla_state (
    ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    policy_id TEXT NOT NULL REFERENCES sla_policies(id) ON DELETE CASCADE,
    started_at TEXT NOT NULL,
    paused_at TEXT,
    elapsed_mins INTEGER NOT NULL DEFAULT 0,
    first_responded_at TEXT,
    resolved_at TEXT,
    breached_response INTEGER NOT NULL DEFAULT 0,
    breached_resolution INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (ticket_id, policy_id)
);

CREATE TABLE IF NOT EXISTS dashboards (
    id TEXT PRIMARY KEY NOT NULL,
    project_id TEXT REFERENCES projects(id) ON DELETE CASCADE,
    owner TEXT NOT NULL,
    shared INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dashboard_widgets (
    id TEXT PRIMARY KEY NOT NULL,
    dashboard_id TEXT NOT NULL REFERENCES dashboards(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    position INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_dashboard_widgets_dash ON dashboard_widgets(dashboard_id, position);

CREATE TABLE IF NOT EXISTS intake_forms (
    id TEXT PRIMARY KEY NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    default_kind TEXT NOT NULL DEFAULT 'task',
    default_priority TEXT NOT NULL DEFAULT 'medium',
    fields_json TEXT NOT NULL DEFAULT '[]',
    public_enabled INTEGER NOT NULL DEFAULT 0,
    require_auth INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
