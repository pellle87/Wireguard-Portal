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

    if (entra_enabled()) {
        job_run('entra_sync', (int) setting('entra_sync_minutes', '5'), 'entra_sync', $force);
    }

    if (oidc_enabled()) {
        job_run('oidc_check', (int) setting('oidc_check_minutes', '60'), 'oidc_check_users', $force);
    }
}

/**
 * Background jobs of the enabled identity providers: label => job name.
 */
function identity_jobs(): array
{
    $jobs = [];

    if (entra_enabled()) {
        $jobs['Microsoft 365'] = 'entra_sync';
    }

    if (oidc_enabled()) {
        $jobs[oidc_label()] = 'oidc_check';
    }

    return $jobs;
}

/**
 * Runs $function when the job's interval has passed (one runner at a time).
 */
function job_run(string $name, int $minutes, callable $function, bool $force): void
{
    $interval = max(1, $minutes) * 60;
    $last = db_value('SELECT last_run_at FROM jobs WHERE name = ?', [$name]);

    if (!$force && $last !== null && strtotime((string) $last) > time() - $interval) {
        return;
    }

    $lock = 'wgportal_' . $name;

    if ((int) db_value('SELECT GET_LOCK(?, 0)', [$lock]) !== 1) {
        return;
    }

    try {
        job_record($name, 'running', '');
        job_record($name, 'ok', (string) $function());
    } catch (Throwable $e) {
        job_record($name, 'error', $e->getMessage());
        error_log('wgportal ' . $name . ': ' . $e->getMessage());
    } finally {
        db_value('SELECT RELEASE_LOCK(?)', [$lock]);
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
    $entraUsers = db_all("SELECT id, username, entra_oid, role FROM users WHERE auth_source = 'entra'");

    if ($accessMembers === [] && count($entraUsers) > 0) {
        throw new RuntimeException('Access group returned 0 members – aborting to avoid removing all users.');
    }

    $adminGroup = setting('entra_admin_group_id');
    $adminMembers = is_guid($adminGroup) ? entra_group_users($adminGroup) : [];

    // Members of every group linked to a profile, merged per profile.
    $profileMembers = [];

    foreach (all_profile_groups() as $groupId => $profileIds) {
        if (!is_guid($groupId)) {
            continue;
        }

        $groupMembers = entra_group_users($groupId);

        foreach ($profileIds as $profileId) {
            $profileMembers[$profileId] = ($profileMembers[$profileId] ?? []) + $groupMembers;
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
        $groupProfiles = [];

        foreach ($profileMembers as $profileId => $members) {
            if (isset($members[$oid])) {
                $groupProfiles[] = $profileId;
            }
        }

        $changed = user_set_profiles((int) $user['id'], 'entra', $groupProfiles);

        if ($role !== $user['role']) {
            db_exec('UPDATE users SET role = ? WHERE id = ?', [$role, $user['id']]);
            $changed = true;
        }

        if ($changed) {
            $updated++;
        }
    }

    if ($changedPeers || $updated > 0) {
        wg_bump_config_version();
    }

    return sprintf('members=%d removed=%d updated=%d', count($accessMembers), $removed, $updated);
}
