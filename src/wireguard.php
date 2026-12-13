<?php
declare(strict_types=1);

const WG_KEY_REGEX = '/^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$/';

/**
 * Generates a WireGuard (Curve25519) key pair. Returns [private, public] base64.
 */
function wg_generate_keypair(): array
{
    $private = random_bytes(32);
    $private[0] = chr(ord($private[0]) & 248);
    $private[31] = chr((ord($private[31]) & 127) | 64);
    $public = sodium_crypto_scalarmult_base($private);

    return [base64_encode($private), base64_encode($public)];
}

function wg_generate_psk(): string
{
    return base64_encode(random_bytes(32));
}

function wg_valid_key(string $key): bool
{
    return (bool) preg_match(WG_KEY_REGEX, $key);
}

function wg_server_pubkey(): string
{
    $manual = setting('wg_server_pubkey_manual');

    return $manual !== '' ? $manual : setting('wg_server_pubkey');
}

/**
 * Finds the lowest free IPv4 address in a tunnel network.
 */
function wg_allocate_ip(array $network): string
{
    $parsed = ipv4_cidr_parse($network['cidr']);

    if ($parsed === null) {
        throw new RuntimeException('Invalid network.');
    }

    [, , $first, $last] = $parsed;

    $usedList = array_column(db_all('SELECT ip_address FROM devices WHERE network_id = ?', [$network['id']]), 'ip_address');
    $used = array_flip($usedList);
    $used[$network['server_ip']] = true;

    for ($candidate = $first; $candidate <= $last; $candidate++) {
        $ip = long2ip($candidate);

        if (!isset($used[$ip])) {
            return $ip;
        }
    }

    throw new RuntimeException(t('ip_pool_exhausted'));
}

function device_count(int $userId): int
{
    return (int) db_value('SELECT COUNT(*) FROM devices WHERE user_id = ?', [$userId]);
}

/**
 * Creates a new device (peer) for a user.
 */
function device_create(array $user, string $name, int $profileId, int $networkId): int
{
    $selected = null;

    foreach (user_device_options($user) as $option) {
        if ((int) $option['profile']['id'] === $profileId && (int) $option['network']['id'] === $networkId) {
            $selected = $option;
        }
    }

    if ($selected === null) {
        throw new RuntimeException(t('network_not_allowed'));
    }

    if ($selected['full']) {
        throw new RuntimeException(t('device_limit_reached', ['max' => (int) $selected['profile']['max_devices']]));
    }

    $network = $selected['network'];

    [$private, $public] = wg_generate_keypair();
    $psk = wg_generate_psk();

    $pdo = db();
    $pdo->beginTransaction();

    try {
        db_value("SELECT GET_LOCK('wgportal_ip_alloc', 10)");
        $ip = wg_allocate_ip($network);

        db_exec(
            'INSERT INTO devices (user_id, network_id, profile_id, name, public_key, private_key_enc, psk_enc, ip_address) '
            . 'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            [$user['id'], $network['id'], $profileId, $name, $public, encrypt_secret($private), encrypt_secret($psk), $ip]
        );

        $id = (int) $pdo->lastInsertId();
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    } finally {
        db_value("SELECT RELEASE_LOCK('wgportal_ip_alloc')");
    }

    wg_bump_config_version();
    audit(
        'device_created',
        'device=' . $id . ' profile=' . $selected['profile']['name'] . ' network=' . $network['name'] . ' ip=' . $ip . ' name=' . $name,
        (int) $user['id']
    );

    return $id;
}

function device_delete(int $deviceId): void
{
    $device = db_one('SELECT * FROM devices WHERE id = ?', [$deviceId]);

    if ($device === null) {
        return;
    }

    db_exec('DELETE FROM devices WHERE id = ?', [$deviceId]);
    wg_bump_config_version();
    audit('device_deleted', 'device=' . $deviceId . ' ip=' . $device['ip_address'], (int) $device['user_id']);
}

/**
 * Creates the user's first VPN connection on first login.
 */
function ensure_first_device(array $user): void
{
    if ((int) $user['first_device_created'] === 1) {
        return;
    }

    try {
        $option = user_default_option($user);

        if ($option !== null && device_count((int) $user['id']) === 0) {
            device_create($user, t('default_device_name'), (int) $option['profile']['id'], (int) $option['network']['id']);
        }

        db_exec('UPDATE users SET first_device_created = 1 WHERE id = ?', [$user['id']]);
    } catch (Throwable $e) {
        error_log('wgportal: first device creation failed: ' . $e->getMessage());
        flash('error', t('first_device_failed'));
    }
}

/**
 * Builds the client configuration for a device.
 */
function device_client_config(array $device): string
{
    $network = network_get((int) $device['network_id']);
    $private = decrypt_secret($device['private_key_enc']);
    $psk = decrypt_secret($device['psk_enc']);

    if ($network === null || $private === null || $psk === null) {
        throw new RuntimeException('Could not build configuration.');
    }

    $lines = [
        '[Interface]',
        'PrivateKey = ' . $private,
        'Address = ' . $device['ip_address'] . '/32',
    ];

    if (!empty($network['dns'])) {
        $lines[] = 'DNS = ' . $network['dns'];
    }

    if (setting('wg_mtu') !== '') {
        $lines[] = 'MTU = ' . (int) setting('wg_mtu');
    }

    $lines[] = '';
    $lines[] = '[Peer]';
    $lines[] = 'PublicKey = ' . wg_server_pubkey();
    $lines[] = 'PresharedKey = ' . $psk;
    $lines[] = 'AllowedIPs = ' . $network['allowed_ips'];
    $lines[] = 'Endpoint = ' . wg_endpoint();

    if ((int) $network['keepalive'] > 0) {
        $lines[] = 'PersistentKeepalive = ' . (int) $network['keepalive'];
    }

    return implode("\n", $lines) . "\n";
}

function wg_endpoint(): string
{
    $host = setting('wg_endpoint_host');
    $port = setting('wg_listen_port', '51820');

    if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $host = '[' . $host . ']';
    }

    return $host . ':' . $port;
}

function wg_is_ready(): bool
{
    return setting('wg_endpoint_host') !== '' && wg_valid_key(wg_server_pubkey());
}

function device_filename(array $device): string
{
    $base = preg_replace('/[^A-Za-z0-9_-]+/', '-', $device['name']) ?: 'wg';
    $base = trim(substr($base, 0, 15), '-');

    return ($base !== '' ? $base : 'wg') . '.conf';
}

function wg_bump_config_version(): void
{
    db_exec(
        "INSERT INTO settings (k, v, encrypted) VALUES ('agent_config_version', '1', 0) "
        . "ON DUPLICATE KEY UPDATE v = CAST(v AS UNSIGNED) + 1"
    );
    settings_all(true);
}

/**
 * Current configuration version, read directly from the database so that a
 * long-polling request sees changes made by other requests.
 */
function wg_config_version(): int
{
    return (int) db_value("SELECT v FROM settings WHERE k = 'agent_config_version'");
}

/**
 * Long polling for the agent: returns as soon as the configuration version
 * differs from $known, or after $timeout seconds.
 */
function wg_wait_for_change(int $known, int $timeout): int
{
    $deadline = microtime(true) + $timeout;

    do {
        // Accounts whose time just ran out change the peer list too.
        users_expire_due();
        $current = wg_config_version();

        if ($current !== $known) {
            return $current;
        }

        usleep(500000);
    } while (microtime(true) < $deadline && connection_status() === CONNECTION_NORMAL);

    return wg_config_version();
}

/**
 * For every active, non-expired user: which profile/network pairs they may use.
 * Same structure as user_allowed_map().
 */
function wg_allowed_by_user(): array
{
    $profileNetworks = [];

    foreach (db_all('SELECT profile_id, network_id FROM profile_networks') as $row) {
        $profileNetworks[(int) $row['profile_id']][] = (int) $row['network_id'];
    }

    $defaults = array_map('intval', array_column(db_all('SELECT id FROM profiles WHERE is_default = 1'), 'id'));
    $assigned = [];

    foreach (db_all('SELECT user_id, profile_id FROM user_profiles') as $row) {
        $assigned[(int) $row['user_id']][] = (int) $row['profile_id'];
    }

    $result = [];
    $active = db_all(
        "SELECT id FROM users WHERE status = 'active' AND (expires_at IS NULL OR expires_at > NOW())"
    );

    foreach ($active as $user) {
        $userId = (int) $user['id'];
        $map = ['pairs' => [], 'networks' => []];

        foreach (array_unique(array_merge($defaults, $assigned[$userId] ?? [])) as $profileId) {
            foreach ($profileNetworks[$profileId] ?? [] as $networkId) {
                $map['pairs'][$profileId][$networkId] = true;
                $map['networks'][$networkId] = true;
            }
        }

        $result[$userId] = $map;
    }

    return $result;
}

/**
 * Peer list for the agent: enabled devices of active users, in a network
 * that the user's current profile still allows.
 */
function wg_peers_export(): string
{
    $allowed = wg_allowed_by_user();
    $rows = db_all(
        "SELECT d.user_id, d.network_id, d.profile_id, d.public_key, d.psk_enc, d.ip_address FROM devices d "
        . "JOIN users u ON u.id = d.user_id "
        . "WHERE d.enabled = 1 AND u.status = 'active' AND (u.expires_at IS NULL OR u.expires_at > NOW()) "
        . "ORDER BY d.id"
    );

    $lines = ['# wgportal-peers v1'];

    foreach ($rows as $row) {
        if (!isset($allowed[(int) $row['user_id']]) || !device_allowed($row, $allowed[(int) $row['user_id']])) {
            continue;
        }

        $psk = decrypt_secret($row['psk_enc']);

        if ($psk === null || !wg_valid_key($row['public_key']) || !wg_valid_key($psk)) {
            continue;
        }

        $lines[] = '';
        $lines[] = '[Peer]';
        $lines[] = 'PublicKey = ' . $row['public_key'];
        $lines[] = 'PresharedKey = ' . $psk;
        $lines[] = 'AllowedIPs = ' . $row['ip_address'] . '/32';
    }

    return implode("\n", $lines) . "\n";
}

/**
 * Interface addresses (one per network) and listen port for the agent.
 */
function wg_interface_export(): string
{
    $lines = [];

    foreach (networks_all() as $network) {
        $parsed = ipv4_cidr_parse($network['cidr']);

        if ($parsed !== null) {
            $lines[] = 'Address=' . $network['server_ip'] . '/' . $parsed[1];
        }
    }

    $lines[] = 'ListenPort=' . (int) setting('wg_listen_port', '51820');

    return implode("\n", $lines) . "\n";
}

/**
 * Firewall definition for the agent. Rules are evaluated in order; the
 * network's default action applies when no rule matches.
 *
 *   NET  <cidr> <ACCEPT|DROP> <nat 0|1>
 *   RULE <cidr> <ACCEPT|DROP> <destination> <any|tcp|udp|icmp> <ports|->
 */
function wg_firewall_export(): string
{
    $lines = ['# wgportal-fw v1'];

    foreach (networks_all() as $network) {
        $cidr = ipv4_cidr_normalize($network['cidr']);

        if ($cidr === null) {
            continue;
        }

        foreach (firewall_rules((int) $network['id']) as $rule) {
            $destination = ipv4_cidr_normalize($rule['destination']);

            if ($destination === null) {
                continue;
            }

            $ports = '-';

            if (in_array($rule['protocol'], ['tcp', 'udp'], true) && !empty($rule['ports'])) {
                $ports = normalize_ports((string) $rule['ports']) ?? '-';
            }

            $lines[] = sprintf(
                'RULE %s %s %s %s %s',
                $cidr,
                $rule['action'] === 'allow' ? 'ACCEPT' : 'DROP',
                $destination,
                $rule['protocol'],
                $ports
            );
        }

        $lines[] = sprintf(
            'NET %s %s %d',
            $cidr,
            $network['fw_default'] === 'allow' ? 'ACCEPT' : 'DROP',
            (int) $network['nat'] === 1 ? 1 : 0
        );
    }

    return implode("\n", $lines) . "\n";
}

/**
 * Processes "wg show <if> dump" output reported by the agent.
 */
function wg_process_report(string $body): void
{
    $lines = preg_split('/\r?\n/', trim($body)) ?: [];

    foreach ($lines as $line) {
        if (str_starts_with($line, 'pubkey ')) {
            $key = trim(substr($line, 7));

            if (wg_valid_key($key) && $key !== setting('wg_server_pubkey')) {
                setting_set('wg_server_pubkey', $key);
            }

            continue;
        }

        $fields = explode("\t", $line);

        if (count($fields) !== 8 || !wg_valid_key($fields[0])) {
            continue;
        }

        [$publicKey, , $endpoint, , $handshake, $rx, $tx] = $fields;
        $handshakeAt = ((int) $handshake) > 0 ? date('Y-m-d H:i:s', (int) $handshake) : null;
        $endpoint = $endpoint === '(none)' ? null : mb_substr($endpoint, 0, 64);

        db_exec(
            'UPDATE devices SET last_handshake_at = COALESCE(?, last_handshake_at), '
            . 'last_endpoint = COALESCE(?, last_endpoint), rx_bytes = ?, tx_bytes = ? WHERE public_key = ?',
            [$handshakeAt, $endpoint, (int) $rx, (int) $tx, $publicKey]
        );
    }
}

function format_bytes(int $bytes): string
{
    $units = ['B', 'KB', 'MB', 'GB', 'TB'];
    $i = 0;
    $value = (float) $bytes;

    while ($value >= 1024 && $i < count($units) - 1) {
        $value /= 1024;
        $i++;
    }

    return round($value, 1) . ' ' . $units[$i];
}
