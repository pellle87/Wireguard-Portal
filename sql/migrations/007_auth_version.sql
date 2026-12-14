-- Incremented when a user's password or MFA is reset; signs out other sessions.
ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_version INT UNSIGNED NOT NULL DEFAULT 0 AFTER expiry_handled;
