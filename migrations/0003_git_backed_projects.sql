-- Strictly Git-backed projects and optional in-.git orphan ref storage (refs/desk/state).

ALTER TABLE projects ADD COLUMN git_provider TEXT NOT NULL DEFAULT 'veco';
ALTER TABLE projects ADD COLUMN repo_url TEXT;
ALTER TABLE projects ADD COLUMN storage_mode TEXT NOT NULL DEFAULT 'local';
ALTER TABLE projects ADD COLUMN git_ref TEXT NOT NULL DEFAULT 'refs/desk/state';
ALTER TABLE projects ADD COLUMN last_git_sync_at TEXT;
ALTER TABLE projects ADD COLUMN last_git_sync_sha TEXT;
ALTER TABLE projects ADD COLUMN last_git_sync_error TEXT;

UPDATE projects
SET repo_url = 'https://veco.bresilla.com/' || repo_binding || '.git'
WHERE repo_binding IS NOT NULL
  AND trim(repo_binding) != ''
  AND (repo_url IS NULL OR trim(repo_url) = '');
