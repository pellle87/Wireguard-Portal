<?php
declare(strict_types=1);

/**
 * Writes an entry to the audit log.
 */
function audit(string $action, string $details = '', ?int $userId = null, ?string $actor = null): void
{
    if ($actor === null) {
        $current = current_user();
        $actor = $current !== null ? $current['username'] : (PHP_SAPI === 'cli' ? 'system' : 'anonymous');
    }

    $ip = PHP_SAPI === 'cli' ? null : client_ip();

    db_exec(
        'INSERT INTO audit_log (user_id, actor, action, details, ip) VALUES (?, ?, ?, ?, ?)',
        [$userId, mb_substr($actor, 0, 255), $action, $details, $ip]
    );
}
