-- A profile can be linked to several Entra groups (previously one column).
CREATE TABLE IF NOT EXISTS profile_groups (
    profile_id INT UNSIGNED NOT NULL,
    entra_group_id CHAR(36) NOT NULL,
    name VARCHAR(255) NULL,
    PRIMARY KEY (profile_id, entra_group_id),
    KEY idx_profile_groups_group (entra_group_id),
    CONSTRAINT fk_profile_groups_profile FOREIGN KEY (profile_id) REFERENCES profiles (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO profile_groups (profile_id, entra_group_id)
SELECT id, LOWER(entra_group_id) FROM profiles WHERE entra_group_id IS NOT NULL AND entra_group_id <> '';

-- Each profile now points to exactly one network; keep the default network in sync.
UPDATE profiles p
SET p.default_network_id = (SELECT MIN(pn.network_id) FROM profile_networks pn WHERE pn.profile_id = p.id)
WHERE p.default_network_id IS NULL
   OR p.default_network_id NOT IN (SELECT pn2.network_id FROM profile_networks pn2 WHERE pn2.profile_id = p.id);
