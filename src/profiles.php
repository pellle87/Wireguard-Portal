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
 * Effective profile: admin override, then Entra group mapping, then default.
 */
function effective_profile(array $user): ?array
{
    foreach (['profile_id', 'auto_profile_id'] as $column) {
        if (!empty($user[$column])) {
            $profile = db_one('SELECT * FROM profiles WHERE id = ?', [$user[$column]]);

            if ($profile !== null) {
                return $profile;
            }
        }
    }

    return profile_default();
}

/**
 * Picks the first (lowest priority number) profile whose Entra group is in $groupIds.
 */
function profile_for_groups(array $groupIds): ?int
{
    $lookup = array_flip(array_map('strtolower', $groupIds));

    foreach (profiles_all() as $profile) {
        $group = strtolower((string) $profile['entra_group_id']);

        if ($group !== '' && isset($lookup[$group])) {
            return (int) $profile['id'];
        }
    }

    return null;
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
