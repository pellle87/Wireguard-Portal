<?php
declare(strict_types=1);

/*
 * Background jobs run inside the app (no OS cron needed). They are triggered
 * by the WireGuard agent's regular polling and from the admin overview.
 */

function jobs_run_due(bool $force = false): void
{
    users_expire_due();

    try {
        update_check();
    } catch (Throwable $e) {
        error_log('wgportal update check: ' . $e->getMessage());
    }

    if (!entra_enabled()) {
        return;
    }

    $interval = max(1, (int) setting('entra_sync_minutes', '5')) * 60;
    $last = db_value("SELECT last_run_at FROM jobs WHERE name = 'entra_sync'");

    if (!$force && $last !== null && strtotime((string) $last) > time() - $interval) {
        return;
    }

    $locked = (int) db_value("SELECT GET_LOCK('wgportal_entra_sync', 0)");

    if ($locked !== 1) {
        return;
    }

    try {
        job_record('entra_sync', 'running', '');
        $message = entra_sync();
        job_record('entra_sync', 'ok', $message);
    } catch (Throwable $e) {
        job_record('entra_sync', 'error', $e->getMessage());
        error_log('wgportal entra_sync: ' . $e->getMessage());
    } finally {
        db_value("SELECT RELEASE_LOCK('wgportal_entra_sync')");
    }
}

function job_record(string $name, string $status, string $message): void
{
    db_exec(
        'INSERT INTO jobs (name, last_run_at, last_status, last_message) VALUES (?, NOW(), ?, ?) '
        . 'ON DUPLICATE KEY UPDATE last_run_at = NOW(), last_status = VALUES(last_status), last_message = VALUES(last_message)',
        [$name, $status, mb_substr($message, 0, 2000)]
    );
}

/**
 * Removes portal users whose Entra account is disabled, deleted or no longer
 * in the access group, and refreshes roles and group-based profiles.
 */
function entra_sync(): string
{
    $accessMembers = entra_group_users(setting('entra_access_group_id'));
    $entraUsers = db_all("SELECT id, username, entra_oid, role, auto_profile_id FROM users WHERE auth_source = 'entra'");

    if ($accessMembers === [] && count($entraUsers) > 0) {
        throw new RuntimeException('Access group returned 0 members – aborting to avoid removing all users.');
    }

    $adminGroup = setting('entra_admin_group_id');
    $adminMembers = is_guid($adminGroup) ? entra_group_users($adminGroup) : [];

    $profileMembers = [];

    foreach (profiles_all() as $profile) {
        if (is_guid((string) $profile['entra_group_id'])) {
            $profileMembers[(int) $profile['id']] = entra_group_users((string) $profile['entra_group_id']);
        }
    }

    $removed = 0;
    $updated = 0;
    $changedPeers = false;

    foreach ($entraUsers as $user) {
        $oid = strtolower((string) $user['entra_oid']);
        $member = $accessMembers[$oid] ?? null;

        if ($member === null || ($member['accountEnabled'] ?? true) === false) {
            $reason = $member === null ? 'removed from access group or deleted in Entra' : 'account disabled in Entra';
            db_exec('DELETE FROM users WHERE id = ?', [$user['id']]);
            audit('user_removed', $user['username'] . ': ' . $reason, (int) $user['id'], 'entra-sync');
            $removed++;
            $changedPeers = true;
            continue;
        }

        $role = isset($adminMembers[$oid]) ? 'admin' : 'user';
        $autoProfile = null;

        foreach (profiles_all() as $profile) {
            $pid = (int) $profile['id'];

            if (isset($profileMembers[$pid][$oid])) {
                $autoProfile = $pid;
                break;
            }
        }

        $currentAuto = $user['auto_profile_id'] === null ? null : (int) $user['auto_profile_id'];

        if ($role !== $user['role'] || $autoProfile !== $currentAuto) {
            db_exec('UPDATE users SET role = ?, auto_profile_id = ? WHERE id = ?', [$role, $autoProfile, $user['id']]);
            $updated++;
        }
    }

    if ($changedPeers || $updated > 0) {
        wg_bump_config_version();
    }

    return sprintf('members=%d removed=%d updated=%d', count($accessMembers), $removed, $updated);
}
