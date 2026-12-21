-- Store scoped permissions, audiences, parent session JTI, and expiry on SSH keys.
ALTER TABLE ssh_keys ADD COLUMN admin INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ssh_keys ADD COLUMN claims_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE ssh_keys ADD COLUMN audiences_json TEXT NOT NULL DEFAULT '["desk"]';
ALTER TABLE ssh_keys ADD COLUMN parent_jti TEXT;
ALTER TABLE ssh_keys ADD COLUMN expires_at INTEGER;
