-- A user can now hold several access profiles at once: the default profile
-- (everyone), profiles from Entra groups and profiles assigned manually.
CREATE TABLE IF NOT EXISTS user_profiles (
    user_id INT UNSIGNED NOT NULL,
    profile_id INT UNSIGNED NOT NULL,
    source ENUM('manual', 'entra') NOT NULL,
    PRIMARY KEY (user_id, profile_id, source),
    KEY idx_user_profiles_profile (profile_id),
    CONSTRAINT fk_user_profiles_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_profiles_profile FOREIGN KEY (profile_id) REFERENCES profiles (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO user_profiles (user_id, profile_id, source)
SELECT id, profile_id, 'manual' FROM users WHERE profile_id IS NOT NULL;

INSERT IGNORE INTO user_profiles (user_id, profile_id, source)
SELECT id, auto_profile_id, 'entra' FROM users WHERE auto_profile_id IS NOT NULL;

-- Each device belongs to the profile it was created under.
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS profile_id INT UNSIGNED NULL AFTER network_id,
    ADD CONSTRAINT fk_devices_profile FOREIGN KEY IF NOT EXISTS (profile_id) REFERENCES profiles (id) ON DELETE SET NULL;

UPDATE devices d
    JOIN users u ON u.id = d.user_id
SET d.profile_id = COALESCE(
    u.profile_id,
    u.auto_profile_id,
    (SELECT p.id FROM profiles p WHERE p.is_default = 1 ORDER BY p.priority LIMIT 1)
)
WHERE d.profile_id IS NULL;
