-- Forge / Git remote credentials for authenticated repo discovery and refs/desk/state push/pull.

CREATE TABLE IF NOT EXISTS git_accounts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'veco',
    base_url TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    token TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_git_accounts_provider ON git_accounts(provider);

ALTER TABLE projects ADD COLUMN git_account_id TEXT NULL;
