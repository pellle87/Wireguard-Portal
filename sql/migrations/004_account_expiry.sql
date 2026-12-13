ALTER TABLE users
    ADD COLUMN IF NOT EXISTS expires_at DATETIME NULL AFTER disabled_reason,
    ADD COLUMN IF NOT EXISTS expiry_handled TINYINT(1) NOT NULL DEFAULT 0 AFTER expires_at,
    ADD INDEX IF NOT EXISTS idx_users_expires (expires_at, expiry_handled);
