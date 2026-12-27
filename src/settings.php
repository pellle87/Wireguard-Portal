<?php
declare(strict_types=1);

/**
 * Default values for all settings stored in the database.
 */
function settings_defaults(): array
{
    return [
        'app_name' => 'WG Portal',
        'setup_completed' => '0',
        'default_lang' => 'sv',
        'local_login_enabled' => '1',
        'local_require_mfa' => '0',
        'login_max_per_account' => '5',
        'login_max_per_ip' => '20',
        'login_window_minutes' => '15',
        'trusted_proxies' => '',

        'wg_endpoint_host' => '',
        'wg_listen_port' => '51820',
        'wg_mtu' => '',
        'wg_server_pubkey' => '',
        'wg_server_pubkey_manual' => '',
        'agent_token_hash' => '',
        'agent_last_seen' => '',
        'agent_last_ip' => '',
        'agent_config_version' => '0',
        'agent_live_seen' => '',

        'update_cache' => '',
        'update_last_check' => '',

        'entra_enabled' => '0',
        'entra_tenant_id' => '',
        'entra_client_id' => '',
        'entra_client_secret' => '',
        'entra_access_group_id' => '',
        'entra_admin_group_id' => '',
        'entra_sync_minutes' => '5',
        'entra_button_label' => 'Microsoft 365',

        'password_login_disabled' => '0',
        'passkey_login_disabled' => '0',

        'oidc_enabled' => '0',
        'oidc_button_label' => 'Pocket ID',
        'oidc_issuer' => '',
        'oidc_client_id' => '',
        'oidc_client_secret' => '',
        'oidc_scopes' => 'openid profile email groups',
        'oidc_groups_claim' => 'groups',
        'oidc_username_claim' => 'preferred_username',
        'oidc_access_group' => '',
        'oidc_admin_group' => '',
        'oidc_check_minutes' => '60',
        'oidc_max_inactive_days' => '0',
        'oidc_discovery_cache' => '',
        'oidc_jwks_cache' => '',
        'oidc_seen_groups' => '',
    ];
}

function settings_all(bool $reload = false): array
{
    static $cache = null;

    if ($cache !== null && !$reload) {
        return $cache;
    }

    $cache = settings_defaults();

    foreach (db_all('SELECT k, v, encrypted FROM settings') as $row) {
        $value = $row['v'];

        if ((int) $row['encrypted'] === 1) {
            $value = decrypt_secret($value) ?? '';
        }

        $cache[$row['k']] = (string) $value;
    }

    return $cache;
}

function setting(string $key, string $default = ''): string
{
    $all = settings_all();

    return array_key_exists($key, $all) ? (string) $all[$key] : $default;
}

function setting_bool(string $key): bool
{
    return setting($key) === '1';
}

function setting_set(string $key, string $value, bool $encrypted = false): void
{
    $stored = $encrypted ? encrypt_secret($value) : $value;

    db_exec(
        'INSERT INTO settings (k, v, encrypted) VALUES (?, ?, ?) '
        . 'ON DUPLICATE KEY UPDATE v = VALUES(v), encrypted = VALUES(encrypted)',
        [$key, $stored, $encrypted ? 1 : 0]
    );

    settings_all(true);
}
