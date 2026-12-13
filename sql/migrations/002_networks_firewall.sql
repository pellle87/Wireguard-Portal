CREATE TABLE IF NOT EXISTS networks (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    description VARCHAR(255) NULL,
    cidr VARCHAR(18) NOT NULL,
    server_ip VARCHAR(15) NOT NULL,
    allowed_ips TEXT NOT NULL,
    dns VARCHAR(255) NULL,
    keepalive INT UNSIGNED NOT NULL DEFAULT 25,
    nat TINYINT(1) NOT NULL DEFAULT 1,
    fw_default ENUM('allow', 'deny') NOT NULL DEFAULT 'deny',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_networks_cidr (cidr)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS firewall_rules (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    network_id INT UNSIGNED NOT NULL,
    position INT NOT NULL DEFAULT 0,
    action ENUM('allow', 'deny') NOT NULL DEFAULT 'allow',
    destination VARCHAR(18) NOT NULL,
    protocol ENUM('any', 'tcp', 'udp', 'icmp') NOT NULL DEFAULT 'any',
    ports VARCHAR(100) NULL,
    description VARCHAR(255) NULL,
    KEY idx_rules_network (network_id, position),
    CONSTRAINT fk_rules_network FOREIGN KEY (network_id) REFERENCES networks (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS profile_networks (
    profile_id INT UNSIGNED NOT NULL,
    network_id INT UNSIGNED NOT NULL,
    PRIMARY KEY (profile_id, network_id),
    CONSTRAINT fk_pn_profile FOREIGN KEY (profile_id) REFERENCES profiles (id) ON DELETE CASCADE,
    CONSTRAINT fk_pn_network FOREIGN KEY (network_id) REFERENCES networks (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- The first network is built from the 0.01 settings and default profile.
-- Dynamic SQL keeps this re-runnable after the profile columns are dropped.
SET @wgportal_sql := IF(
    (SELECT COUNT(*) FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'profiles' AND COLUMN_NAME = 'allowed_ips') > 0,
    'INSERT IGNORE INTO networks (name, description, cidr, server_ip, allowed_ips, dns, keepalive, nat, fw_default)
        SELECT ''Klienter'', NULL,
            COALESCE((SELECT v FROM settings WHERE k = ''wg_network''), ''10.66.0.0/24''),
            COALESCE((SELECT v FROM settings WHERE k = ''wg_server_ip''), ''10.66.0.1''),
            p.allowed_ips, p.dns, p.keepalive, 1, ''allow''
        FROM profiles p
        ORDER BY p.is_default DESC, p.id
        LIMIT 1',
    'INSERT IGNORE INTO networks (name, cidr, server_ip, allowed_ips, fw_default)
        SELECT ''Klienter'', ''10.66.0.0/24'', ''10.66.0.1'', ''10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16'', ''allow''
        FROM DUAL
        WHERE NOT EXISTS (SELECT 1 FROM networks)'
);

EXECUTE IMMEDIATE @wgportal_sql;

ALTER TABLE devices ADD COLUMN IF NOT EXISTS network_id INT UNSIGNED NULL AFTER user_id;

UPDATE devices SET network_id = (SELECT MIN(id) FROM networks) WHERE network_id IS NULL;

ALTER TABLE devices
    MODIFY network_id INT UNSIGNED NOT NULL,
    ADD CONSTRAINT fk_devices_network FOREIGN KEY IF NOT EXISTS (network_id) REFERENCES networks (id);

ALTER TABLE profiles
    ADD COLUMN IF NOT EXISTS default_network_id INT UNSIGNED NULL AFTER is_default,
    ADD CONSTRAINT fk_profiles_default_network FOREIGN KEY IF NOT EXISTS (default_network_id) REFERENCES networks (id) ON DELETE SET NULL;

INSERT IGNORE INTO profile_networks (profile_id, network_id)
SELECT p.id, (SELECT MIN(id) FROM networks) FROM profiles p;

UPDATE profiles SET default_network_id = (SELECT MIN(id) FROM networks) WHERE default_network_id IS NULL;

ALTER TABLE profiles
    DROP COLUMN IF EXISTS allowed_ips,
    DROP COLUMN IF EXISTS dns,
    DROP COLUMN IF EXISTS keepalive;

DELETE FROM settings WHERE k IN ('wg_network', 'wg_server_ip');
