-- One WireGuard server (interface) per network, each with its own key pair
-- and listen port. Several networks may still share one interface.
CREATE TABLE IF NOT EXISTS wg_interfaces (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(15) NOT NULL,
    listen_port INT UNSIGNED NOT NULL,
    public_key VARCHAR(44) NULL,
    public_key_manual VARCHAR(44) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_wg_interfaces_name (name),
    UNIQUE KEY uq_wg_interfaces_port (listen_port)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- The existing single server becomes wg0, with the same port and key, so
-- existing client configurations keep working.
INSERT IGNORE INTO wg_interfaces (name, listen_port, public_key, public_key_manual)
SELECT
    'wg0',
    COALESCE((SELECT CAST(v AS UNSIGNED) FROM settings WHERE k = 'wg_listen_port' AND v REGEXP '^[0-9]{1,5}$'), 51820),
    (SELECT NULLIF(v, '') FROM settings WHERE k = 'wg_server_pubkey'),
    (SELECT NULLIF(v, '') FROM settings WHERE k = 'wg_server_pubkey_manual');

ALTER TABLE networks ADD COLUMN IF NOT EXISTS interface_id INT UNSIGNED NULL AFTER id;

UPDATE networks SET interface_id = (SELECT id FROM wg_interfaces WHERE name = 'wg0') WHERE interface_id IS NULL;

ALTER TABLE networks ADD CONSTRAINT fk_networks_interface FOREIGN KEY IF NOT EXISTS (interface_id) REFERENCES wg_interfaces (id);
