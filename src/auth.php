<?php
declare(strict_types=1);

const LOGIN_WINDOW_MINUTES = 15;
const LOGIN_MAX_PER_IDENT = 5;
const LOGIN_MAX_PER_IP = 20;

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

    if ($row === null || account_block_reason($row) !== null) {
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

function logout_user(): void
{
    $_SESSION = [];
    session_regenerate_id(true);
}

function login_throttled(string $ident): bool
{
    $since = date('Y-m-d H:i:s', time() - LOGIN_WINDOW_MINUTES * 60);

    $byIdent = (int) db_value(
        'SELECT COUNT(*) FROM login_attempts WHERE ident = ? AND created_at > ?',
        [mb_strtolower($ident), $since]
    );
    $byIp = (int) db_value(
        'SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND created_at > ?',
        [client_ip(), $since]
    );

    return $byIdent >= LOGIN_MAX_PER_IDENT || $byIp >= LOGIN_MAX_PER_IP;
}

function record_failed_login(string $ident): void
{
    db_exec('INSERT INTO login_attempts (ident, ip) VALUES (?, ?)', [mb_strtolower($ident), client_ip()]);
    db_exec('DELETE FROM login_attempts WHERE created_at < (NOW() - INTERVAL 1 DAY)');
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
