<?php
declare(strict_types=1);

/*
 * Time-limited accounts. An account with expires_at in the past is treated
 * like a disabled account: no sign-in and no VPN peers. Extending or
 * removing the limit restores access, devices are kept.
 */

const EXPIRY_UNITS = ['hours' => 3600, 'days' => 86400];

function user_is_expired(array $user): bool
{
    return !empty($user['expires_at']) && strtotime((string) $user['expires_at']) <= time();
}

/**
 * Why an account may not be used right now, or null if it is fine.
 */
function account_block_reason(array $user): ?string
{
    if ($user['status'] !== 'active') {
        return t('account_disabled');
    }

    if (user_is_expired($user)) {
        return t('account_expired');
    }

    return null;
}

/**
 * Turns "valid for N hours/days" into a timestamp, counted from now.
 */
function expiry_from_duration(int $amount, string $unit): ?string
{
    if ($amount < 1 || $amount > 3650 || !isset(EXPIRY_UNITS[$unit])) {
        return null;
    }

    return date('Y-m-d H:i:s', time() + $amount * EXPIRY_UNITS[$unit]);
}

/**
 * Parses a date/time from an <input type="datetime-local"> field.
 */
function expiry_from_datetime(string $value): ?string
{
    $date = DateTimeImmutable::createFromFormat('Y-m-d\TH:i', $value);

    if ($date === false || $date->getTimestamp() <= time()) {
        return null;
    }

    return $date->format('Y-m-d H:i:00');
}

function user_set_expiry(int $userId, ?string $expiresAt): void
{
    db_exec('UPDATE users SET expires_at = ?, expiry_handled = 0 WHERE id = ?', [$expiresAt, $userId]);
    wg_bump_config_version();
}

/**
 * Handles accounts whose time ran out since the last check: logs them and
 * notifies the agent so their peers are removed. Returns the number handled.
 */
function users_expire_due(): int
{
    $due = db_all(
        'SELECT id, username, expires_at FROM users '
        . 'WHERE expires_at IS NOT NULL AND expires_at <= NOW() AND expiry_handled = 0'
    );

    foreach ($due as $user) {
        db_exec('UPDATE users SET expiry_handled = 1 WHERE id = ?', [$user['id']]);
        audit('user_expired', $user['username'] . ' (' . $user['expires_at'] . ')', (int) $user['id'], 'system');
    }

    if ($due !== []) {
        wg_bump_config_version();
    }

    return count($due);
}

/**
 * Short human text such as "3 d 4 h" for the time left.
 */
function expiry_remaining(string $expiresAt): string
{
    $seconds = strtotime($expiresAt) - time();

    if ($seconds <= 0) {
        return t('expired');
    }

    $days = intdiv($seconds, 86400);
    $hours = intdiv($seconds % 86400, 3600);
    $minutes = intdiv($seconds % 3600, 60);

    if ($days > 0) {
        return t('time_left_days', ['d' => $days, 'h' => $hours]);
    }

    if ($hours > 0) {
        return t('time_left_hours', ['h' => $hours, 'm' => $minutes]);
    }

    return t('time_left_minutes', ['m' => max(1, $minutes)]);
}

/**
 * Badge HTML for the account's expiry (escaped, safe to echo).
 */
function expiry_badge(array $user): string
{
    if (empty($user['expires_at'])) {
        return '';
    }

    if (user_is_expired($user)) {
        return '<span class="badge badge-warn">' . e(t('expired')) . '</span>';
    }

    $soon = strtotime((string) $user['expires_at']) - time() < 86400;
    $class = $soon ? 'badge badge-warn' : 'badge';

    return '<span class="' . $class . '" title="' . e(format_datetime($user['expires_at'])) . '">'
        . e(t('expires_in', ['time' => expiry_remaining((string) $user['expires_at'])]))
        . '</span>';
}
