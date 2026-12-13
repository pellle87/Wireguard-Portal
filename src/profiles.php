<?php
declare(strict_types=1);

function profiles_all(): array
{
    return db_all('SELECT * FROM profiles ORDER BY priority, name');
}

function profile_default(): ?array
{
    return db_one('SELECT * FROM profiles WHERE is_default = 1 ORDER BY priority LIMIT 1')
        ?? db_one('SELECT * FROM profiles ORDER BY priority LIMIT 1');
}

/**
 * All profiles a user holds: the default profile (everyone), profiles from
 * Entra groups and profiles assigned manually. Ordered by priority.
 */
function user_profiles(array $user): array
{
    return db_all(
        'SELECT DISTINCT p.* FROM profiles p '
        . 'LEFT JOIN user_profiles up ON up.profile_id = p.id AND up.user_id = ? '
        . 'WHERE p.is_default = 1 OR up.user_id IS NOT NULL '
        . 'ORDER BY p.priority, p.name',
        [$user['id']]
    );
}

/**
 * Where each of the user's profiles comes from: profile id => [default|entra|manual].
 */
function user_profile_sources(array $user): array
{
    $sources = [];

    foreach (profiles_all() as $profile) {
        if ((int) $profile['is_default'] === 1) {
            $sources[(int) $profile['id']][] = 'default';
        }
    }

    foreach (db_all('SELECT profile_id, source FROM user_profiles WHERE user_id = ?', [$user['id']]) as $row) {
        $sources[(int) $row['profile_id']][] = $row['source'];
    }

    return $sources;
}

/**
 * Replaces the user's profiles of one source. Returns true if anything changed.
 */
function user_set_profiles(int $userId, string $source, array $profileIds): bool
{
    $wanted = array_values(array_unique(array_map('intval', $profileIds)));
    sort($wanted);

    $current = array_map(
        'intval',
        array_column(db_all('SELECT profile_id FROM user_profiles WHERE user_id = ? AND source = ?', [$userId, $source]), 'profile_id')
    );
    sort($current);

    if ($wanted === $current) {
        return false;
    }

    db_exec('DELETE FROM user_profiles WHERE user_id = ? AND source = ?', [$userId, $source]);

    foreach ($wanted as $profileId) {
        db_exec('INSERT IGNORE INTO user_profiles (user_id, profile_id, source) VALUES (?, ?, ?)', [$userId, $profileId, $source]);
    }

    return true;
}

/**
 * Ids of all profiles linked to at least one of $groupIds.
 */
function profiles_for_groups(array $groupIds): array
{
    $groupIds = array_values(array_unique(array_filter(array_map('strtolower', $groupIds), 'is_guid')));

    if ($groupIds === []) {
        return [];
    }

    $placeholders = implode(', ', array_fill(0, count($groupIds), '?'));
    $rows = db_all(
        'SELECT DISTINCT profile_id FROM profile_groups WHERE entra_group_id IN (' . $placeholders . ')',
        $groupIds
    );

    return array_map('intval', array_column($rows, 'profile_id'));
}

/**
 * Entra groups linked to a profile.
 */
function profile_groups(int $profileId): array
{
    return db_all('SELECT * FROM profile_groups WHERE profile_id = ? ORDER BY name, entra_group_id', [$profileId]);
}

/**
 * All Entra groups linked to any profile: group id => [profile ids].
 */
function all_profile_groups(): array
{
    $result = [];

    foreach (db_all('SELECT profile_id, entra_group_id FROM profile_groups') as $row) {
        $result[strtolower($row['entra_group_id'])][] = (int) $row['profile_id'];
    }

    return $result;
}

/**
 * Users holding a profile, with how they got it (manual and/or entra).
 */
function profile_members(int $profileId): array
{
    return db_all(
        'SELECT u.id, u.username, u.display_name, u.auth_source, u.status, '
        . "GROUP_CONCAT(up.source) AS sources "
        . 'FROM user_profiles up JOIN users u ON u.id = up.user_id '
        . 'WHERE up.profile_id = ? '
        . 'GROUP BY u.id, u.username, u.display_name, u.auth_source, u.status '
        . 'ORDER BY u.display_name, u.username',
        [$profileId]
    );
}

/**
 * Display name of an Entra group, or null if it cannot be read.
 */
function entra_group_name(string $groupId): ?string
{
    if (!entra_enabled()) {
        return null;
    }

    try {
        $json = graph_request('GET', '/groups/' . rawurlencode($groupId) . '?$select=displayName');

        return isset($json['displayName']) ? mb_substr((string) $json['displayName'], 0, 255) : null;
    } catch (Throwable $e) {
        return null;
    }
}

/**
 * Validates and normalises a comma separated list of CIDRs.
 */
function normalize_cidr_list(string $input): ?string
{
    $parts = preg_split('/[\s,]+/', trim($input), -1, PREG_SPLIT_NO_EMPTY) ?: [];

    if ($parts === []) {
        return null;
    }

    foreach ($parts as $cidr) {
        if (!is_valid_cidr($cidr)) {
            return null;
        }
    }

    return implode(', ', $parts);
}

function is_valid_cidr(string $cidr): bool
{
    if (!str_contains($cidr, '/')) {
        return false;
    }

    [$ip, $prefix] = explode('/', $cidr, 2);

    if (!ctype_digit($prefix)) {
        return false;
    }

    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return (int) $prefix <= 32;
    }

    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        return (int) $prefix <= 128;
    }

    return false;
}

function normalize_ip_list(string $input): ?string
{
    $parts = preg_split('/[\s,]+/', trim($input), -1, PREG_SPLIT_NO_EMPTY) ?: [];

    foreach ($parts as $ip) {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return null;
        }
    }

    return implode(', ', $parts);
}

function is_guid(string $value): bool
{
    return (bool) preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $value);
}
