<?php
declare(strict_types=1);

/*
 * Integration tests against a real MariaDB server (run in GitHub Actions).
 *
 * Required environment:
 *   WGPORTAL_DB_HOST, WGPORTAL_DB_PORT, WGPORTAL_DB_NAME, WGPORTAL_DB_USER,
 *   WGPORTAL_DB_PASS, WGPORTAL_APP_KEY, WGPORTAL_BASE_URL
 *
 * The database user must be allowed to drop and create the test database.
 * Every scenario starts from an empty database.
 */

$failures = 0;

function check(string $name, bool $ok, string $detail = ''): void
{
    global $failures;

    echo ($ok ? 'PASS ' : 'FAIL ') . $name . ($ok || $detail === '' ? '' : ' – ' . $detail) . PHP_EOL;

    if (!$ok) {
        $failures++;

        // Shown as an annotation on the GitHub Actions run.
        if (getenv('GITHUB_ACTIONS') === 'true') {
            echo '::error title=' . $name . '::' . str_replace(["\r", "\n"], ' ', $detail) . PHP_EOL;
        }
    }
}

function reset_database(): void
{
    $name = getenv('WGPORTAL_DB_NAME');

    if (!preg_match('/^[A-Za-z0-9_]+$/', (string) $name)) {
        throw new RuntimeException('Unsafe database name.');
    }

    db()->exec('DROP DATABASE IF EXISTS `' . $name . '`');
    db()->exec('CREATE DATABASE `' . $name . '` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci');
    db()->exec('USE `' . $name . '`');
}

function run_sql_file(string $file, ?int $limit = null): void
{
    $statements = preg_split('/;\s*$/m', (string) file_get_contents($file)) ?: [];
    $statements = array_values(array_filter($statements, fn ($s) => trim($s) !== ''));

    if ($limit !== null) {
        $statements = array_slice($statements, 0, $limit);
    }

    foreach ($statements as $statement) {
        db()->exec($statement);
    }
}

function column_exists(string $table, string $column): bool
{
    return db_value(
        'SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
        [$table, $column]
    ) > 0;
}

function foreign_key_exists(string $table, string $name): bool
{
    return db_value(
        "SELECT COUNT(*) FROM information_schema.TABLE_CONSTRAINTS "
        . "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND CONSTRAINT_NAME = ? AND CONSTRAINT_TYPE = 'FOREIGN KEY'",
        [$table, $name]
    ) > 0;
}

function check_schema(string $scenario): void
{
    $migrations = (int) db_value('SELECT COUNT(*) FROM migrations');
    $files = count(glob(APP_ROOT . '/sql/migrations/*.sql') ?: []);

    check("$scenario: all migrations recorded", $migrations === $files, "$migrations of $files");
    check("$scenario: devices.network_id", column_exists('devices', 'network_id'));
    check("$scenario: profiles.default_network_id", column_exists('profiles', 'default_network_id'));
    check("$scenario: profiles.allowed_ips dropped", !column_exists('profiles', 'allowed_ips'));
    check("$scenario: users.theme", column_exists('users', 'theme'));
    check("$scenario: users.expires_at", column_exists('users', 'expires_at'));
    check("$scenario: user_profiles table", column_exists('user_profiles', 'source'));
    check("$scenario: profile_groups table", column_exists('profile_groups', 'entra_group_id'));
    check("$scenario: users.auth_version", column_exists('users', 'auth_version'));
    check("$scenario: devices.profile_id", column_exists('devices', 'profile_id'));
    check("$scenario: fk_devices_profile", foreign_key_exists('devices', 'fk_devices_profile'));
    check("$scenario: fk_devices_network", foreign_key_exists('devices', 'fk_devices_network'));
    check("$scenario: fk_profiles_default_network", foreign_key_exists('profiles', 'fk_profiles_default_network'));
    check("$scenario: one network", (int) db_value('SELECT COUNT(*) FROM networks') >= 1);
    check("$scenario: networks.interface_id", column_exists('networks', 'interface_id'));
    check("$scenario: fk_networks_interface", foreign_key_exists('networks', 'fk_networks_interface'));
    check("$scenario: wg0 exists", db_value("SELECT name FROM wg_interfaces ORDER BY id LIMIT 1") === 'wg0');
    check(
        "$scenario: networks on wg0",
        (int) db_value('SELECT COUNT(*) FROM networks WHERE interface_id IS NULL') === 0
    );
}

set_exception_handler(function (Throwable $e): void {
    $message = get_class($e) . ': ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine();
    echo 'FATAL ' . $message . PHP_EOL;

    if (getenv('GITHUB_ACTIONS') === 'true') {
        echo '::error title=Uncaught exception::' . str_replace(["\r", "\n"], ' ', $message) . PHP_EOL;
    }

    exit(1);
});

// Bootstrapping migrates whatever database it connects to; start clean afterwards.
require dirname(__DIR__) . '/src/bootstrap.php';

// ------------------------------------------------------------ fresh install
reset_database();
db_migrate();
check_schema('fresh');

// Running again must be a no-op.
db_migrate();
check('fresh: second run is a no-op', true);

// ------------------------------------------------------------ re-run every migration after 001
db_exec("DELETE FROM migrations WHERE name <> '001_initial.sql'");

try {
    db_migrate();
    check('rerun: migrations 002+ are re-runnable', true);
} catch (Throwable $e) {
    check('rerun: migrations 002+ are re-runnable', false, $e->getMessage());
}

check_schema('rerun');

// ------------------------------------------------------------ upgrade from 0.01 with data
reset_database();
run_sql_file(APP_ROOT . '/sql/migrations/001_initial.sql');
db()->exec('CREATE TABLE migrations (name VARCHAR(191) NOT NULL PRIMARY KEY, applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)');
db_exec("INSERT INTO migrations (name) VALUES ('001_initial.sql')");
db_exec("INSERT INTO settings (k, v) VALUES ('wg_network', '10.77.0.0/24'), ('wg_server_ip', '10.77.0.1')");
db_exec("INSERT INTO users (auth_source, username, role) VALUES ('local', 'old.user', 'user')");
[$priv, $pub] = wg_generate_keypair();
db_exec(
    'INSERT INTO devices (user_id, name, public_key, private_key_enc, psk_enc, ip_address) VALUES (1, ?, ?, ?, ?, ?)',
    ['Old laptop', $pub, encrypt_secret($priv), encrypt_secret(wg_generate_psk()), '10.77.0.2']
);

try {
    db_migrate();
    check('upgrade 0.01: migrations applied', true);
} catch (Throwable $e) {
    check('upgrade 0.01: migrations applied', false, $e->getMessage());
}

check_schema('upgrade');
check('upgrade: network taken from 0.01 settings', db_value('SELECT cidr FROM networks LIMIT 1') === '10.77.0.0/24');
check('upgrade: device moved to the network', (int) db_value('SELECT COUNT(*) FROM devices WHERE network_id IS NOT NULL') === 1);
check('upgrade: profile linked to network', (int) db_value('SELECT COUNT(*) FROM profile_networks') === 1);
check('upgrade: device got the default profile', (int) db_value('SELECT COUNT(*) FROM devices WHERE profile_id IS NOT NULL') === 1);

// ------------------------------------------------------------ half-applied 002 (state of a failed 0.02–0.05 install)
reset_database();
run_sql_file(APP_ROOT . '/sql/migrations/001_initial.sql');
db()->exec('CREATE TABLE migrations (name VARCHAR(191) NOT NULL PRIMARY KEY, applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)');
db_exec("INSERT INTO migrations (name) VALUES ('001_initial.sql')");
// Everything up to and including "UPDATE devices SET network_id" (the failing ALTER came next).
run_sql_file(APP_ROOT . '/sql/migrations/002_networks_firewall.sql', 7);

try {
    db_migrate();
    check('partial 002: recovers', true);
} catch (Throwable $e) {
    check('partial 002: recovers', false, $e->getMessage());
}

check_schema('partial');

// ------------------------------------------------------------ application logic on a fresh database
reset_database();
db_migrate();
settings_all(true);

setting_set('wg_endpoint_host', 'vpn.example.com');
setting_set('wg_server_pubkey', $pub);
setting_set('entra_client_secret', 'secret-value', true);
settings_all(true);
check('settings: encrypted round trip', setting('entra_client_secret') === 'secret-value');

$networkId = (int) db_value('SELECT MIN(id) FROM networks');
db_exec(
    "INSERT INTO networks (name, cidr, server_ip, allowed_ips, fw_default) VALUES ('Management', '10.68.0.0/24', '10.68.0.1', '10.0.0.0/16', 'deny')"
);
$mgmtId = (int) db()->lastInsertId();
db_exec(
    "INSERT INTO firewall_rules (network_id, position, action, destination, protocol, ports) VALUES (?, 10, 'allow', '10.0.0.0/16', 'tcp', '22,443')",
    [$mgmtId]
);

db_exec("INSERT INTO users (auth_source, username, role) VALUES ('local', 'test.user', 'user')");
$user = db_one("SELECT * FROM users WHERE username = 'test.user'");
$defaultProfileId = (int) db_value('SELECT id FROM profiles WHERE is_default = 1');
$deviceId = device_create($user, 'Laptop', $defaultProfileId, $networkId);
check('device: created', $deviceId > 0);

try {
    device_create($user, 'Sneaky', $defaultProfileId, $mgmtId);
    check('device: network outside profile refused', false);
} catch (RuntimeException $e) {
    check('device: network outside profile refused', true);
}

// A second profile (Management, max 1 device) assigned manually.
db_exec("INSERT INTO profiles (name, priority, is_default, default_network_id, max_devices) VALUES ('Management', 10, 0, ?, 1)", [$mgmtId]);
$mgmtProfileId = (int) db()->lastInsertId();
db_exec('INSERT INTO profile_networks (profile_id, network_id) VALUES (?, ?)', [$mgmtProfileId, $mgmtId]);

try {
    device_create($user, 'Not yet', $mgmtProfileId, $mgmtId);
    check('profiles: profile not held is refused', false);
} catch (RuntimeException $e) {
    check('profiles: profile not held is refused', true);
}

check('profiles: assign manual profile', user_set_profiles((int) $user['id'], 'manual', [$mgmtProfileId]));
check('profiles: unchanged assignment reports no change', !user_set_profiles((int) $user['id'], 'manual', [$mgmtProfileId]));
check('profiles: user holds default + manual', count(user_profiles($user)) === 2);
check('profiles: two device options', count(user_device_options($user)) === 2);

$mgmtDevice = device_create($user, 'Admin laptop', $mgmtProfileId, $mgmtId);
check('profiles: device in second profile', $mgmtDevice > 0);

try {
    device_create($user, 'Too many', $mgmtProfileId, $mgmtId);
    check('profiles: per-profile limit enforced', false);
} catch (RuntimeException $e) {
    check('profiles: per-profile limit enforced', true);
}

check('profiles: both peers exported', substr_count(wg_peers_export(), '[Peer]') === 2);
user_set_profiles((int) $user['id'], 'manual', []);
check('profiles: removed profile drops its peer', substr_count(wg_peers_export(), '[Peer]') === 1);
user_set_profiles((int) $user['id'], 'entra', [$mgmtProfileId]);
check('profiles: entra-assigned profile restores peer', substr_count(wg_peers_export(), '[Peer]') === 2);
check('profiles: no groups, no profiles', profiles_for_groups([]) === []);
db_exec('INSERT INTO profile_groups (profile_id, entra_group_id, name) VALUES (?, ?, ?)', [$mgmtProfileId, 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', 'IT']);
check('profiles: group maps to profile (case-insensitive)', profiles_for_groups(['AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE']) === [$mgmtProfileId]);
check('profiles: all_profile_groups', all_profile_groups() === ['aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' => [$mgmtProfileId]]);
check('profiles: member listed with source', ($m = profile_members($mgmtProfileId)) !== [] && str_contains((string) $m[0]['sources'], 'entra'));

$device = db_one('SELECT * FROM devices WHERE id = ?', [$deviceId]);
$config = device_client_config($device);
check('device: client config', str_contains($config, 'Endpoint = vpn.example.com:51820') && str_contains($config, 'PrivateKey = '));

check('agent: peers exported', substr_count(wg_peers_export(), '[Peer]') === 2);
check('agent: firewall rule exported', str_contains(wg_firewall_export(), 'RULE 10.68.0.0/24 ACCEPT 10.0.0.0/16 tcp 22,443'));
check('agent: interface has two addresses', substr_count(wg_interface_export(), 'Address=') === 2);

// ------------------------------------------------------------ one WireGuard server per network
$wg0 = wg_primary_interface();
check('servers: one interface, both networks', preg_match('/^IF wg0 51820 \S+ \S+$/m', wg_interfaces_export()) === 1);
check('servers: legacy key fallback for wg0', wg_interface_pubkey($wg0) === $pub);

$wg1Id = wg_interface_create();
$wg1 = wg_interface_get($wg1Id);
check('servers: next name and port', $wg1['name'] === 'wg1' && (int) $wg1['listen_port'] === 51821);
check('servers: port in use detected', wg_port_taken(51821) && !wg_port_taken(51821, $wg1Id));

try {
    wg_interface_create(51821);
    check('servers: duplicate port refused', false);
} catch (RuntimeException $e) {
    check('servers: duplicate port refused', true);
}

$chosenId = wg_interface_create(51900);
check('servers: chosen port', (int) wg_interface_get($chosenId)['listen_port'] === 51900 && wg_next_free_port() === 51901);
db_exec('DELETE FROM wg_interfaces WHERE id = ?', [$chosenId]);
db_exec('UPDATE networks SET interface_id = ? WHERE id = ?', [$wg1Id, $mgmtId]);

$export = wg_interfaces_export();
check('servers: two interfaces exported', substr_count($export, "\nIF ") === 2);
check('servers: management on wg1', str_contains($export, 'IF wg1 51821 10.68.0.1/24'));
check('servers: peers split per interface', substr_count(wg_peers_export((int) $wg0['id']), '[Peer]') === 1
    && substr_count(wg_peers_export($wg1Id), '[Peer]') === 1);
check('servers: legacy peers = primary interface', substr_count(wg_peers_export(), '[Peer]') === 1);
check('servers: legacy interface export = primary only', substr_count(wg_interface_export(), 'Address=') === 1);

$mgmtNetwork = network_get($mgmtId);
check('servers: not ready before the agent reports wg1', !wg_is_ready($mgmtNetwork) && !wg_is_ready());

[, $wg1Pub] = wg_generate_keypair();
wg_process_report("interface wg0\npubkey $pub\ninterface wg1\npubkey $wg1Pub\n");
check('servers: reported key stored per interface', wg_interface_pubkey(wg_interface_get($wg1Id)) === $wg1Pub);
check('servers: ready after report', wg_is_ready($mgmtNetwork) && wg_is_ready());

$mgmtConfig = device_client_config(db_one('SELECT * FROM devices WHERE id = ?', [$mgmtDevice]));
check('servers: client config uses own key and port', str_contains($mgmtConfig, 'PublicKey = ' . $wg1Pub)
    && str_contains($mgmtConfig, 'Endpoint = vpn.example.com:51821'));
check('servers: other network unchanged', str_contains(device_client_config($device), 'PublicKey = ' . $pub)
    && str_contains(device_client_config($device), ':51820'));

// A legacy report (no "interface" line) belongs to the primary interface.
[, $otherPub] = wg_generate_keypair();
wg_process_report("pubkey $otherPub\n");
check('servers: legacy report updates wg0', wg_interface_get((int) $wg0['id'])['public_key'] === $otherPub);
wg_process_report("interface wg0\npubkey $pub\n");

db_exec('UPDATE wg_interfaces SET public_key_manual = ? WHERE id = ?', [$otherPub, $wg1Id]);
check('servers: manual key wins', wg_interface_pubkey(wg_interface_get($wg1Id)) === $otherPub);

db_exec('UPDATE networks SET interface_id = ? WHERE id = ?', [$wg0['id'], $mgmtId]);
wg_interfaces_cleanup();
check('servers: unused interface removed', wg_interface_get($wg1Id) === null);
check('servers: primary interface kept', wg_primary_interface()['name'] === 'wg0');

$version = wg_config_version();
wg_bump_config_version();
check('agent: config version increments', wg_config_version() === $version + 1);
check('agent: wait returns at once on stale version', wg_wait_for_change($version, 5) === $version + 1);

db_exec('UPDATE users SET expires_at = (NOW() - INTERVAL 1 MINUTE) WHERE id = ?', [$user['id']]);
check('expiry: one account handled', users_expire_due() === 1);
check('expiry: peers removed', substr_count(wg_peers_export(), '[Peer]') === 0);
check('expiry: handled only once', users_expire_due() === 0);

job_record('entra_sync', 'ok', 'first');
job_record('entra_sync', 'ok', 'second');
check('jobs: upsert', db_value("SELECT last_message FROM jobs WHERE name = 'entra_sync'") === 'second');

record_failed_login('someone');
check('auth: login attempts recorded', (int) db_value('SELECT COUNT(*) FROM login_attempts') === 1);

// Revoking sessions bumps the user's auth version.
$before = (int) db_value('SELECT auth_version FROM users WHERE id = ?', [$user['id']]);
user_revoke_sessions((int) $user['id']);
check('auth: sessions revoked', (int) db_value('SELECT auth_version FROM users WHERE id = ?', [$user['id']]) === $before + 1);

// Database dump and restore (backups before updates).
$dump = tempnam(sys_get_temp_dir(), 'dump');
$userCount = (int) db_value('SELECT COUNT(*) FROM users');
db_exec("UPDATE users SET display_name = ? WHERE id = ?", ["Line one\nline 'two' \\ end", $user['id']]);
$rows = backup_db_dump($dump);
check('backup: dump has rows', $rows > 0);

db()->exec('SET FOREIGN_KEY_CHECKS=0');
db_exec('DELETE FROM devices');
db_exec('DELETE FROM users WHERE id = ?', [$user['id']]);
db()->exec('SET FOREIGN_KEY_CHECKS=1');
db()->exec('CREATE TABLE newer_version_table (id INT)');

$stream = fopen($dump, 'rb');
backup_db_restore($stream);
fclose($stream);
unlink($dump);

check('backup: users restored', (int) db_value('SELECT COUNT(*) FROM users') === $userCount);
check('backup: multi-line value restored', db_value('SELECT display_name FROM users WHERE id = ?', [$user['id']]) === "Line one\nline 'two' \\ end");
check('backup: newer tables dropped', !in_array('newer_version_table', db_tables(), true));
check('backup: migrations intact', (int) db_value('SELECT COUNT(*) FROM migrations') === count(glob(APP_ROOT . '/sql/migrations/*.sql')));
check('backup: foreign keys back on', (int) db_value('SELECT @@FOREIGN_KEY_CHECKS') === 1);

// Brute-force limits from settings.
setting_set('login_max_per_account', '3');
setting_set('login_max_per_ip', '100');
setting_set('login_window_minutes', '10');
check('auth: not blocked below limit', !login_throttled('someone'));
record_failed_login('someone');
record_failed_login('someone');
check('auth: blocked at limit', login_throttled('someone'));
check('auth: block listed', count(array_filter(login_blocks(), fn ($b) => $b['value'] === 'someone')) === 1);
check('auth: block audited', (int) db_value("SELECT COUNT(*) FROM audit_log WHERE action = 'login_blocked'") === 1);
login_unblock('account', 'someone');
check('auth: unblocked', !login_throttled('someone'));

// Client IP behind trusted proxies.
check('ip: IPv4 CIDR match', ip_matches('172.18.0.5', '172.18.0.0/16') && !ip_matches('172.19.0.5', '172.18.0.0/16'));
check('ip: IPv6 CIDR match', ip_matches('2001:db8::1', '2001:db8::/32') && !ip_matches('2001:db9::1', '2001:db8::/32'));
check('ip: single address', ip_matches('10.0.0.1', '10.0.0.1') && !ip_matches('10.0.0.2', '10.0.0.1'));
check('ip: proxy list validation', normalize_proxy_list('10.10.100.10, 172.18.0.0/16') !== null && normalize_proxy_list('10.0.0.0/33') === null);

$_SERVER['REMOTE_ADDR'] = '10.10.100.10';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.7';
setting_set('trusted_proxies', '');
check('ip: untrusted proxy is not believed', client_ip() === '10.10.100.10');
setting_set('trusted_proxies', '10.10.100.10');
check('ip: trusted proxy gives client IP', client_ip() === '198.51.100.7');
$_SERVER['HTTP_X_FORWARDED_FOR'] = '6.6.6.6, 198.51.100.7';
check('ip: spoofed left-most entry ignored', client_ip() === '198.51.100.7');
setting_set('trusted_proxies', '10.10.100.10, 172.18.0.0/16');
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.7, 172.18.0.3';
check('ip: chained proxies skipped', client_ip() === '198.51.100.7');
unset($_SERVER['HTTP_X_FORWARDED_FOR']);
$_SERVER['HTTP_X_REAL_IP'] = '203.0.113.9';
check('ip: X-Real-IP fallback', client_ip() === '203.0.113.9');
unset($_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_X_REAL_IP']);

echo PHP_EOL . ($failures === 0 ? 'ALL TESTS PASSED' : $failures . ' TEST(S) FAILED') . PHP_EOL;
// ------------------------------------------------------------ OIDC (Pocket ID and others)
$issuer = 'https://id.example.test';
$rsa = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$rsaDetails = openssl_pkey_get_details($rsa)['rsa'];
$jwk = ['kty' => 'RSA', 'kid' => 'k1', 'use' => 'sig', 'n' => base64url_encode($rsaDetails['n']), 'e' => base64url_encode($rsaDetails['e'])];

setting_set('oidc_enabled', '1');
setting_set('oidc_issuer', $issuer);
setting_set('oidc_client_id', 'wg-portal');
setting_set('oidc_access_group', 'VPN');
setting_set('oidc_admin_group', 'vpn-admins');
// Cached discovery and keys: the test needs no network.
setting_set('oidc_discovery_cache', (string) json_encode([
    '_for' => $issuer,
    '_at' => time(),
    'issuer' => $issuer,
    'authorization_endpoint' => $issuer . '/authorize',
    'token_endpoint' => $issuer . '/api/oidc/token',
    'jwks_uri' => $issuer . '/.well-known/jwks.json',
    'userinfo_endpoint' => '',
    'token_endpoint_auth_methods_supported' => ['client_secret_basic'],
    'id_token_signing_alg_values_supported' => ['RS256'],
]));
setting_set('oidc_jwks_cache', (string) json_encode(['_for' => $issuer, '_at' => time(), 'keys' => [$jwk]]));
check('oidc: enabled', oidc_enabled());

function make_jwt(array $claims, $key, string $alg = 'RS256', string $kid = 'k1'): string
{
    $header = base64url_encode((string) json_encode(['alg' => $alg, 'kid' => $kid, 'typ' => 'JWT']));
    $payload = base64url_encode((string) json_encode($claims));
    $signature = '';

    if ($alg === 'RS256') {
        openssl_sign($header . '.' . $payload, $signature, $key, OPENSSL_ALGO_SHA256);
    }

    return $header . '.' . $payload . '.' . base64url_encode($signature);
}

$claims = [
    'iss' => $issuer,
    'aud' => 'wg-portal',
    'sub' => 'pocket-0001',
    'exp' => time() + 300,
    'iat' => time(),
    'nonce' => 'n-123',
    'preferred_username' => 'anna',
    'name' => 'Anna Andersson',
    'email' => 'anna@example.test',
    'groups' => ['vpn', 'vpn-mgmt'],
];

$verified = oidc_verify_id_token(make_jwt($claims, $rsa), 'n-123');
check('oidc: valid id token', $verified['sub'] === 'pocket-0001');

$bad = [
    'wrong nonce' => [make_jwt($claims, $rsa), 'other'],
    'wrong audience' => [make_jwt(['aud' => 'someone-else'] + $claims, $rsa), 'n-123'],
    'wrong issuer' => [make_jwt(['iss' => 'https://evil.test'] + $claims, $rsa), 'n-123'],
    'expired' => [make_jwt(['exp' => time() - 3600] + $claims, $rsa), 'n-123'],
    'alg none' => [make_jwt($claims, $rsa, 'none'), 'n-123'],
    'HS256' => [make_jwt($claims, $rsa, 'HS256'), 'n-123'],
    'tampered' => [preg_replace('/\.[^.]+\./', '.' . base64url_encode((string) json_encode(['sub' => 'admin'] + $claims)) . '.', make_jwt($claims, $rsa)), 'n-123'],
    'multiple audiences without azp' => [make_jwt(['aud' => ['wg-portal', 'other']] + $claims, $rsa), 'n-123'],
];

foreach ($bad as $name => [$jwt, $nonce]) {
    try {
        oidc_verify_id_token($jwt, $nonce);
        check('oidc: rejects ' . $name, false);
    } catch (RuntimeException $e) {
        check('oidc: rejects ' . $name, true);
    }
}

check('oidc: azp accepted', oidc_verify_id_token(make_jwt(['aud' => ['wg-portal', 'other'], 'azp' => 'wg-portal'] + $claims, $rsa), 'n-123')['sub'] === 'pocket-0001');

db_exec("INSERT INTO profile_oidc_groups (profile_id, group_name) VALUES (?, 'VPN-Mgmt')", [$mgmtProfileId]);
$anna = oidc_provision_user($verified, 'refresh-1');
check('oidc: seen groups remembered for suggestions', in_array('vpn-mgmt', oidc_seen_groups(), true));
check('oidc: user created', $anna['auth_source'] === 'oidc' && $anna['username'] === 'anna' && $anna['role'] === 'user');
check('oidc: refresh token stored encrypted', decrypt_secret($anna['oidc_refresh_enc']) === 'refresh-1');
check('oidc: profile from group (case-insensitive)', in_array($mgmtProfileId, array_map('intval', array_column(user_profiles($anna), 'id')), true));

$adminClaims = ['groups' => ['vpn', 'vpn-admins']] + $verified;
check('oidc: admin from group', oidc_provision_user($adminClaims, null)['role'] === 'admin');
check('oidc: refresh token kept when none returned', decrypt_secret((string) db_value('SELECT oidc_refresh_enc FROM users WHERE id = ?', [$anna['id']])) === 'refresh-1');

try {
    oidc_provision_user(['groups' => ['other']] + $verified, null);
    check('oidc: not in access group refused', false);
} catch (DomainException $e) {
    check('oidc: not in access group refused', true);
}

$other = oidc_provision_user(['sub' => 'pocket-0002'] + $verified, null);
check('oidc: username collision falls back to sub', $other['username'] === 'pocket-0002');

$anna = db_one('SELECT * FROM users WHERE id = ?', [$anna['id']]);
oidc_disable_user($anna, 'rejected by the provider (invalid_grant)');
check('oidc: disabled by check', db_value('SELECT status FROM users WHERE id = ?', [$anna['id']]) === 'disabled');
check('oidc: user blocked while disabled', account_block_reason(db_one('SELECT * FROM users WHERE id = ?', [$anna['id']])) !== null);
check('oidc: enabled again on sign-in', oidc_provision_user($verified, 'refresh-2')['status'] === 'active');

db_exec("UPDATE users SET status = 'disabled', disabled_reason = 'by admin' WHERE id = ?", [$anna['id']]);

try {
    oidc_provision_user($verified, null);
    check('oidc: admin-disabled user stays disabled', false);
} catch (DomainException $e) {
    check('oidc: admin-disabled user stays disabled', true);
}

// ------------------------------------------------------------ recovery codes
$codes = recovery_generate((int) $user['id']);
check('recovery: ten codes', count($codes) === 10 && count(array_unique($codes)) === 10);
check('recovery: stored hashed', (int) db_value('SELECT COUNT(*) FROM recovery_codes WHERE code_hash = ?', [$codes[0]]) === 0);
check('recovery: code works (case/format-insensitive)', recovery_use((int) $user['id'], strtolower(str_replace('-', ' ', $codes[0]))));
check('recovery: code works only once', !recovery_use((int) $user['id'], $codes[0]));
check('recovery: other user cannot use it', !recovery_use((int) $anna['id'], $codes[1]));
check('recovery: nine left', recovery_remaining((int) $user['id']) === 9);

$temporary = recovery_issue_temporary((int) $user['id']);
check('recovery: own codes unaffected by issued code', recovery_remaining((int) $user['id']) === 9);
db_exec('UPDATE recovery_codes SET expires_at = NOW() - INTERVAL 1 MINUTE WHERE expires_at IS NOT NULL');
check('recovery: expired issued code refused', !recovery_use((int) $user['id'], $temporary));
check('recovery: issued code works', recovery_use((int) $user['id'], recovery_issue_temporary((int) $user['id'])));

recovery_generate((int) $user['id']);
check('recovery: regenerate replaces own codes', recovery_remaining((int) $user['id']) === 10);

// ------------------------------------------------------------ password-free sign-in
db_exec("INSERT INTO users (auth_source, username, role) VALUES ('local', 'boss', 'admin')");
$bossId = (int) db()->lastInsertId();
setting_set('password_login_disabled', '1');
check('passwordless: no effect without an admin passkey', password_login_allowed());

db_exec(
    "INSERT INTO webauthn_credentials (user_id, credential_id, public_key_pem, name) VALUES (?, 'cred-1', 'pem', 'Key')",
    [$bossId]
);
check('passwordless: in effect with an admin passkey', !password_login_allowed());
check('passwordless: last admin passkey is protected', would_lock_out_admins($bossId));
check('passwordless: other users unaffected', !would_lock_out_admins((int) $user['id']));

db_exec("UPDATE users SET expires_at = NOW() - INTERVAL 1 HOUR WHERE id = ?", [$bossId]);
check('passwordless: expired admin does not count', password_login_allowed());
db_exec('UPDATE users SET expires_at = NULL WHERE id = ?', [$bossId]);
setting_set('password_login_disabled', '0');
check('passwordless: setting off', password_login_allowed());

// SSO-only: passkeys off while an administrator signs in through OIDC.
setting_set('passkey_login_disabled', '1');
check('sso-only: passkeys stay on without an SSO admin', sso_admin_count() === 0 && passkey_login_allowed());

db_exec("INSERT INTO users (auth_source, username, oidc_sub, role) VALUES ('oidc', 'sso-boss', 'pocket-admin', 'admin')");
$ssoBossId = (int) db()->lastInsertId();
check('sso-only: SSO admin counted', sso_admin_count() === 1);
check('sso-only: passkeys off with an SSO admin', !passkey_login_allowed());
check('sso-only: last SSO admin is protected', would_lock_out_admins($ssoBossId));

setting_set('password_login_disabled', '1');
check('sso-only: passwords off, SSO admin is enough', !password_login_allowed());
check('sso-only: passkey admin no longer counts as fallback', admin_fallback_count() === 1);

setting_set('oidc_enabled', '0');
check('sso-only: provider off, passkeys back on', passkey_login_allowed());
check('sso-only: provider off, passkey admin keeps passwords off', !password_login_allowed());
setting_set('oidc_enabled', '1');

db_exec("UPDATE users SET status = 'disabled' WHERE id = ?", [$ssoBossId]);
check('sso-only: disabled SSO admin does not count', passkey_login_allowed());
setting_set('passkey_login_disabled', '0');
setting_set('password_login_disabled', '0');

exit($failures === 0 ? 0 : 1);
