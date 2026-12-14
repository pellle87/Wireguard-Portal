-- Generic OpenID Connect provider (Pocket ID, Authentik, Keycloak, …).
ALTER TABLE users MODIFY auth_source ENUM('local', 'entra', 'oidc') NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_sub VARCHAR(255) NULL AFTER entra_oid;
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_refresh_enc TEXT NULL AFTER oidc_sub;
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_checked_at DATETIME NULL AFTER oidc_refresh_enc;
ALTER TABLE users ADD UNIQUE INDEX IF NOT EXISTS uq_users_oidc_sub (oidc_sub);

ALTER TABLE user_profiles MODIFY source ENUM('manual', 'entra', 'oidc') NOT NULL;

-- Profiles can be linked to groups of the OIDC provider (by group name).
CREATE TABLE IF NOT EXISTS profile_oidc_groups (
    profile_id INT UNSIGNED NOT NULL,
    group_name VARCHAR(191) NOT NULL,
    PRIMARY KEY (profile_id, group_name),
    KEY idx_profile_oidc_groups_name (group_name),
    CONSTRAINT fk_profile_oidc_groups_profile FOREIGN KEY (profile_id) REFERENCES profiles (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- One-time recovery codes for local accounts (stored as HMAC, never in clear text).
-- Codes issued by an administrator expire (expires_at); the user's own codes don't.
CREATE TABLE IF NOT EXISTS recovery_codes (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL,
    code_hash CHAR(64) NOT NULL,
    used_at DATETIME NULL,
    expires_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_recovery_codes_hash (code_hash),
    KEY idx_recovery_codes_user (user_id),
    CONSTRAINT fk_recovery_codes_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
