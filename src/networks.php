<?php
declare(strict_types=1);

/*
 * Tunnel networks (address pools). One WireGuard interface serves all
 * networks; each network has its own client routes, DNS, NAT setting and
 * firewall rules.
 */

function networks_all(): array
{
    return db_all('SELECT * FROM networks ORDER BY name');
}

function network_get(int $id): ?array
{
    return db_one('SELECT * FROM networks WHERE id = ?', [$id]);
}

/**
 * Parses an IPv4 CIDR. Returns [networkLong, prefix, firstHost, lastHost] or null.
 */
function ipv4_cidr_parse(string $cidr): ?array
{
    if (!preg_match('/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/', $cidr, $m)) {
        return null;
    }

    $ip = ip2long($m[1]);
    $prefix = (int) $m[2];

    if ($ip === false || $prefix > 32) {
        return null;
    }

    $mask = $prefix === 0 ? 0 : ((~0 << (32 - $prefix)) & 0xFFFFFFFF);
    $network = $ip & $mask;
    $size = 2 ** (32 - $prefix);

    return [$network, $prefix, $network + 1, $network + $size - 2];
}

/**
 * Normalises an IPv4 CIDR so the address is the network address.
 */
function ipv4_cidr_normalize(string $cidr): ?string
{
    $parsed = ipv4_cidr_parse($cidr);

    if ($parsed === null) {
        return null;
    }

    return long2ip($parsed[0]) . '/' . $parsed[1];
}

function ipv4_in_cidr(string $ip, string $cidr): bool
{
    $parsed = ipv4_cidr_parse($cidr);
    $long = ip2long($ip);

    if ($parsed === null || $long === false) {
        return false;
    }

    $mask = $parsed[1] === 0 ? 0 : ((~0 << (32 - $parsed[1])) & 0xFFFFFFFF);

    return ($long & $mask) === $parsed[0];
}

function ipv4_cidrs_overlap(string $a, string $b): bool
{
    $pa = ipv4_cidr_parse($a);
    $pb = ipv4_cidr_parse($b);

    if ($pa === null || $pb === null) {
        return false;
    }

    $endA = $pa[0] + 2 ** (32 - $pa[1]) - 1;
    $endB = $pb[0] + 2 ** (32 - $pb[1]) - 1;

    return $pa[0] <= $endB && $pb[0] <= $endA;
}

/**
 * Validates a port list such as "443", "80,443" or "1000-2000".
 * Returns the normalised list or null.
 */
function normalize_ports(string $input): ?string
{
    $parts = preg_split('/\s*,\s*/', trim($input), -1, PREG_SPLIT_NO_EMPTY) ?: [];

    if ($parts === [] || count($parts) > 15) {
        return null;
    }

    foreach ($parts as $part) {
        if (!preg_match('/^(\d{1,5})(?:-(\d{1,5}))?$/', $part, $m)) {
            return null;
        }

        $start = (int) $m[1];
        $end = isset($m[2]) ? (int) $m[2] : $start;

        if ($start < 1 || $end > 65535 || $start > $end) {
            return null;
        }
    }

    return implode(',', $parts);
}

/**
 * Network ids a profile may use.
 */
function profile_network_ids(int $profileId): array
{
    $ids = db_all('SELECT network_id FROM profile_networks WHERE profile_id = ?', [$profileId]);

    return array_map('intval', array_column($ids, 'network_id'));
}

function profile_networks(int $profileId): array
{
    return db_all(
        'SELECT n.* FROM networks n JOIN profile_networks pn ON pn.network_id = n.id '
        . 'WHERE pn.profile_id = ? ORDER BY n.name',
        [$profileId]
    );
}

/**
 * Everything the user may create a device for: one entry per profile and
 * network, with how many devices the user already has in that profile.
 */
function user_device_options(array $user): array
{
    $options = [];

    foreach (user_profiles($user) as $profile) {
        $networks = profile_networks((int) $profile['id']);
        $used = profile_device_count((int) $user['id'], (int) $profile['id']);

        foreach ($networks as $network) {
            $options[] = [
                'profile' => $profile,
                'network' => $network,
                'used' => $used,
                'full' => $used >= (int) $profile['max_devices'],
                'label' => count($networks) > 1 ? $profile['name'] . ' – ' . $network['name'] : $profile['name'],
            ];
        }
    }

    return $options;
}

/**
 * Option for the automatically created first device: the default profile
 * and its default network when the user has it, otherwise the first option.
 */
function user_default_option(array $user): ?array
{
    $options = user_device_options($user);

    foreach ($options as $option) {
        $profile = $option['profile'];

        if ((int) $profile['is_default'] === 1 && (int) $option['network']['id'] === (int) $profile['default_network_id']) {
            return $option;
        }
    }

    foreach ($options as $option) {
        if ((int) $option['profile']['is_default'] === 1) {
            return $option;
        }
    }

    return $options[0] ?? null;
}

function profile_device_count(int $userId, int $profileId): int
{
    return (int) db_value('SELECT COUNT(*) FROM devices WHERE user_id = ? AND profile_id = ?', [$userId, $profileId]);
}

/**
 * Which profile/network pairs (and networks) a user may currently use.
 */
function user_allowed_map(array $user): array
{
    $map = ['pairs' => [], 'networks' => []];

    foreach (user_device_options($user) as $option) {
        $profileId = (int) $option['profile']['id'];
        $networkId = (int) $option['network']['id'];
        $map['pairs'][$profileId][$networkId] = true;
        $map['networks'][$networkId] = true;
    }

    return $map;
}

/**
 * A device is allowed when its profile still belongs to the user and still
 * includes the device's network. Devices from before profiles were stored
 * per device only need the network to be in one of the user's profiles.
 */
function device_allowed(array $device, array $map): bool
{
    $networkId = (int) $device['network_id'];

    if (empty($device['profile_id'])) {
        return isset($map['networks'][$networkId]);
    }

    return isset($map['pairs'][(int) $device['profile_id']][$networkId]);
}

function firewall_rules(int $networkId): array
{
    return db_all('SELECT * FROM firewall_rules WHERE network_id = ? ORDER BY position, id', [$networkId]);
}

/**
 * Renumbers rule positions 10, 20, 30 … for a network.
 */
function firewall_renumber(int $networkId): void
{
    $position = 10;

    foreach (firewall_rules($networkId) as $rule) {
        db_exec('UPDATE firewall_rules SET position = ? WHERE id = ?', [$position, $rule['id']]);
        $position += 10;
    }
}
