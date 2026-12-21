ALTER TABLE tokens ADD COLUMN parent_jti TEXT;
ALTER TABLE tokens ADD COLUMN audiences_json TEXT;
CREATE INDEX IF NOT EXISTS idx_tokens_parent_jti ON tokens(parent_jti);
