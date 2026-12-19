-- Add SSH key authentication support alongside HTTP tokens for git_accounts.
ALTER TABLE git_accounts ADD COLUMN auth_mode TEXT NOT NULL DEFAULT 'token';
ALTER TABLE git_accounts ADD COLUMN ssh_private_key TEXT NOT NULL DEFAULT '';
ALTER TABLE git_accounts ADD COLUMN ssh_public_key TEXT NOT NULL DEFAULT '';
ALTER TABLE git_accounts ADD COLUMN ssh_port INTEGER;
