<?php
declare(strict_types=1);

/*
 * Recovery codes and password-free sign-in for local accounts.
 *
 * Recovery codes: a user creates ten one-time codes on My profile. A code
 * replaces the passkey or authenticator app once, after which the user must
 * register a new passkey (or app). An administrator can also issue a single
 * code that is valid for 24 hours, to let a new user register a passkey or
 * to help someone who lost theirs.
 *
 * Codes are stored as HMAC-SHA256 (keyed with the app key and the user id),
 * never in clear text.
 */

const RECOVERY_CODE_COUNT = 10;
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const RECOVERY_ADMIN_HOURS = 24;

function recovery_normalize(string $code): string
{
    return (string) preg_replace('/[^A-Z0-9]/', '', strtoupper($code));
}

function recovery_hash(int $userId, string $code): string
{
    return hash_hmac('sha256', $userId . ':' . recovery_normalize($code), app_key());
}

/**
 * A random code like K7QPM-X2HDT (50 bits).
 */
function recovery_random_code(): string
{
    $code = '';

    for ($i = 0; $i < 10; $i++) {
        $code .= RECOVERY_ALPHABET[random_int(0, strlen(RECOVERY_ALPHABET) - 1)];
    }

    return substr($code, 0, 5) . '-' . substr($code, 5);
}

/**
 * Replaces all of a user's own codes with new ones. Returns them in clear text (shown once).
 */
function recovery_generate(int $userId): array
{
    $codes = [];

    db_exec('DELETE FROM recovery_codes WHERE user_id = ? AND expires_at IS NULL', [$userId]);

    for ($i = 0; $i < RECOVERY_CODE_COUNT; $i++) {
        $code = recovery_random_code();
        db_exec('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)', [$userId, recovery_hash($userId, $code)]);
        $codes[] = $code;
    }

    audit('recovery_codes_generated', '', $userId);

    return $codes;
}

/**
 * A single code issued by an administrator, valid for RECOVERY_ADMIN_HOURS.
 */
function recovery_issue_temporary(int $userId): string
{
    $code = recovery_random_code();

    db_exec(
        'INSERT INTO recovery_codes (user_id, code_hash, expires_at) VALUES (?, ?, NOW() + INTERVAL ' . RECOVERY_ADMIN_HOURS . ' HOUR)',
        [$userId, recovery_hash($userId, $code)]
    );

    return $code;
}

/**
 * Number of unused, unexpired own codes.
 */
function recovery_remaining(int $userId): int
{
    return (int) db_value(
        'SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL AND expires_at IS NULL',
        [$userId]
    );
}

/**
 * Uses a code. Returns true once per valid code.
 */
function recovery_use(int $userId, string $code): bool
{
    if (strlen(recovery_normalize($code)) !== 10) {
        return false;
    }

    $updated = db_exec(
        'UPDATE recovery_codes SET used_at = NOW() '
        . 'WHERE user_id = ? AND code_hash = ? AND used_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())',
        [$userId, recovery_hash($userId, $code)]
    );

    if ($updated === 1) {
        audit('recovery_code_used', 'remaining=' . recovery_remaining($userId), $userId);

        return true;
    }

    return false;
}

function recovery_delete_all(int $userId): void
{
    db_exec('DELETE FROM recovery_codes WHERE user_id = ?', [$userId]);
}

/**
 * Active local administrators with at least one passkey.
 */
function passkey_admin_count(?int $excludeUserId = null): int
{
    $admins = db_all(
        "SELECT u.* FROM users u WHERE u.auth_source = 'local' AND u.role = 'admin' AND u.status = 'active' "
        . 'AND EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)'
    );

    $count = 0;

    foreach ($admins as $admin) {
        if ((int) $admin['id'] !== $excludeUserId && account_block_reason($admin) === null) {
            $count++;
        }
    }

    return $count;
}

/**
 * Whether signing in with username and password is possible.
 * The setting only takes effect while at least one administrator can sign
 * in with a passkey, so the portal can never lock everyone out.
 */
function password_login_allowed(): bool
{
    return !setting_bool('password_login_disabled') || passkey_admin_count() === 0;
}

/**
 * Whether removing a passkey (or the whole admin) would leave no
 * administrator with a passkey while password sign-in is turned off.
 */
function would_lock_out_admins(int $userId): bool
{
    return setting_bool('password_login_disabled')
        && passkey_admin_count() > 0
        && passkey_admin_count($userId) === 0;
}

function auth_source_label(string $source): string
{
    return match ($source) {
        'local' => t('local_account'),
        'entra' => 'Microsoft 365',
        default => oidc_label(),
    };
}
