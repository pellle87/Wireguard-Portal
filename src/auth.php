<?php
declare(strict_types=1);

/**
 * Brute-force protection settings (Admin → Settings → Sign-in protection).
 */
function login_limits(): array
{
    return [
        'per_account' => max(1, (int) setting('login_max_per_account', '5')),
        'per_ip' => max(1, (int) setting('login_max_per_ip', '20')),
        'minutes' => max(1, (int) setting('login_window_minutes', '15')),
    ];
}

/**
 * Returns the logged-in user (fresh from the database) or null.
 * Users that were removed or disabled are logged out immediately.
 */
function current_user(bool $reload = false): ?array
{
    static $user = null;
    static $loaded = false;

    if ($loaded && !$reload) {
        return $user;
    }

    $loaded = true;
    $user = null;

    if (PHP_SAPI === 'cli' || empty($_SESSION['uid'])) {
        return null;
    }

    $row = db_one('SELECT * FROM users WHERE id = ?', [(int) $_SESSION['uid']]);

    // auth_version changes when the password or MFA is reset: every other
    // session of that user is then signed out.
    $sessionVersion = (int) ($_SESSION['auth_version'] ?? -1);

    if ($row === null || account_block_reason($row) !== null || (int) $row['auth_version'] !== $sessionVersion) {
        unset($_SESSION['uid']);

        return null;
    }

    $user = $row;

    return $user;
}

function is_admin(): bool
{
    $user = current_user();

    return $user !== null && $user['role'] === 'admin';
}

function require_login(): array
{
    $user = current_user();

    if ($user === null) {
        redirect('login.php');
    }

    $script = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    $allowed = ['profile.php', 'logout.php', 'webauthn.php'];

    if (!empty($_SESSION['mfa_setup_required']) && !in_array($script, $allowed, true)) {
        flash('warning', t('mfa_setup_required'));
        redirect('profile.php');
    }

    return $user;
}

function require_admin(): array
{
    $user = require_login();

    if ($user['role'] !== 'admin') {
        http_response_code(403);
        exit(t('forbidden'));
    }

    return $user;
}

function user_has_mfa(array $user): bool
{
    if ((int) $user['totp_enabled'] === 1) {
        return true;
    }

    $count = (int) db_value('SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?', [$user['id']]);

    return $count > 0;
}

/**
 * Finalises a login: new session id, bookkeeping and first-time provisioning.
 */
function login_user(array $user, string $method): void
{
    session_regenerate_id(true);
    unset($_SESSION['pending_uid'], $_SESSION['pending_method']);

    $_SESSION['uid'] = (int) $user['id'];
    $_SESSION['auth_version'] = (int) ($user['auth_version'] ?? 0);
    $_SESSION['login_at'] = time();
    $_SESSION['login_method'] = $method;
    $_SESSION['mfa_setup_required'] = false;

    if ($user['auth_source'] === 'local' && $method === 'password' && setting_bool('local_require_mfa')) {
        $_SESSION['mfa_setup_required'] = !user_has_mfa($user);
    }

    db_exec('UPDATE users SET last_login_at = NOW() WHERE id = ?', [$user['id']]);
    $fresh = current_user(true);
    audit('login', 'method=' . $method, (int) $user['id'], $user['username']);

    if ($fresh !== null) {
        ensure_first_device($fresh);
    }
}

/**
 * Signs out all sessions of a user. The current session stays signed in
 * when $keepCurrent is true (e.g. after changing one's own password).
 */
function user_revoke_sessions(int $userId, bool $keepCurrent = false): void
{
    db_exec('UPDATE users SET auth_version = auth_version + 1 WHERE id = ?', [$userId]);

    if ($keepCurrent && (int) ($_SESSION['uid'] ?? 0) === $userId) {
        $_SESSION['auth_version'] = (int) db_value('SELECT auth_version FROM users WHERE id = ?', [$userId]);
        session_regenerate_id(true);
    }
}

function logout_user(): void
{
    $_SESSION = [];
    session_regenerate_id(true);
}

function login_throttled(string $ident): bool
{
    $limits = login_limits();
    $since = date('Y-m-d H:i:s', time() - $limits['minutes'] * 60);

    $byIdent = (int) db_value(
        'SELECT COUNT(*) FROM login_attempts WHERE ident = ? AND created_at > ?',
        [mb_strtolower($ident), $since]
    );
    $byIp = (int) db_value(
        'SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND created_at > ?',
        [client_ip(), $since]
    );

    return $byIdent >= $limits['per_account'] || $byIp >= $limits['per_ip'];
}

function record_failed_login(string $ident): void
{
    $ident = mb_strtolower($ident);
    $ip = client_ip();

    db_exec('INSERT INTO login_attempts (ident, ip) VALUES (?, ?)', [$ident, $ip]);
    db_exec('DELETE FROM login_attempts WHERE created_at < (NOW() - INTERVAL 1 DAY)');

    // Log once when a limit is reached.
    $limits = login_limits();
    $since = date('Y-m-d H:i:s', time() - $limits['minutes'] * 60);
    $byIdent = (int) db_value('SELECT COUNT(*) FROM login_attempts WHERE ident = ? AND created_at > ?', [$ident, $since]);
    $byIp = (int) db_value('SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND created_at > ?', [$ip, $since]);

    if ($byIdent === $limits['per_account']) {
        audit('login_blocked', 'account ' . $ident . ' after ' . $byIdent . ' failed attempts', null, $ident);
    }

    if ($byIp === $limits['per_ip']) {
        audit('login_blocked', 'IP ' . $ip . ' after ' . $byIp . ' failed attempts', null, $ident);
    }
}

/**
 * Accounts and IP addresses currently blocked: [['type' => account|ip, 'value', 'attempts', 'until']].
 */
function login_blocks(): array
{
    $limits = login_limits();
    $since = date('Y-m-d H:i:s', time() - $limits['minutes'] * 60);
    $blocks = [];

    $queries = [
        'account' => ['ident', $limits['per_account']],
        'ip' => ['ip', $limits['per_ip']],
    ];

    foreach ($queries as $type => [$column, $max]) {
        $rows = db_all(
            'SELECT ' . $column . ' AS value, COUNT(*) AS attempts, MIN(created_at) AS first_at FROM login_attempts '
            . 'WHERE created_at > ? GROUP BY ' . $column . ' HAVING COUNT(*) >= ' . (int) $max . ' ORDER BY attempts DESC',
            [$since]
        );

        foreach ($rows as $row) {
            $blocks[] = [
                'type' => $type,
                'value' => (string) $row['value'],
                'attempts' => (int) $row['attempts'],
                'until' => date('Y-m-d H:i:s', strtotime((string) $row['first_at']) + $limits['minutes'] * 60),
            ];
        }
    }

    return $blocks;
}

function login_unblock(string $type, string $value): void
{
    $column = $type === 'ip' ? 'ip' : 'ident';
    db_exec('DELETE FROM login_attempts WHERE ' . $column . ' = ?', [$value]);
}

function clear_failed_logins(string $ident): void
{
    db_exec('DELETE FROM login_attempts WHERE ident = ?', [mb_strtolower($ident)]);
}

/**
 * Verifies a local username/password. Returns the user row or null.
 */
function verify_local_password(string $username, string $password): ?array
{
    $user = db_one(
        "SELECT * FROM users WHERE auth_source = 'local' AND username = ?",
        [$username]
    );

    // Always run a hash check to keep timing similar for unknown users.
    $hash = $user['password_hash'] ?? '$argon2id$v=19$m=65536,t=4,p=1$SWFYaGczT0drSTE4QkRoYQ$AR237q662LxKQwnGLWnfDMSPYDGNGP6Q4uC8uHpZpM0';
    $valid = password_verify($password, (string) $hash);

    if ($user === null || !$valid || $user['password_hash'] === null) {
        return null;
    }

    if (password_needs_rehash($user['password_hash'], PASSWORD_ARGON2ID)) {
        db_exec('UPDATE users SET password_hash = ? WHERE id = ?', [password_hash($password, PASSWORD_ARGON2ID), $user['id']]);
    }

    return $user;
}

function hash_password(string $password): string
{
    return password_hash($password, PASSWORD_ARGON2ID);
}

function password_is_strong_enough(string $password): bool
{
    return mb_strlen($password) >= 12;
}

function flash(string $type, string $message): void
{
    $_SESSION['flash'][] = ['type' => $type, 'message' => $message];
}

function take_flashes(): array
{
    $messages = $_SESSION['flash'] ?? [];
    unset($_SESSION['flash']);

    return $messages;
}
