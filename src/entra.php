<?php
declare(strict_types=1);

/*
 * Microsoft Entra ID (M365): OIDC sign-in and Microsoft Graph (app-only).
 *
 * App registration needs:
 *  - Redirect URI (Web): <base_url>/auth/entra_callback.php
 *  - Application permissions: User.Read.All, GroupMember.Read.All (admin consent)
 */

function entra_enabled(): bool
{
    return setting_bool('entra_enabled')
        && is_guid(setting('entra_tenant_id'))
        && is_guid(setting('entra_client_id'))
        && setting('entra_client_secret') !== ''
        && is_guid(setting('entra_access_group_id'));
}

function entra_authority(): string
{
    return 'https://login.microsoftonline.com/' . setting('entra_tenant_id');
}

function entra_redirect_uri(): string
{
    return url('auth/entra_callback.php');
}

function entra_authorize_url(): string
{
    $state = random_token();
    $nonce = random_token();
    $verifier = random_token(48);

    $_SESSION['oidc'] = [
        'state' => $state,
        'nonce' => $nonce,
        'verifier' => $verifier,
        'expires' => time() + 600,
    ];

    $params = [
        'client_id' => setting('entra_client_id'),
        'response_type' => 'code',
        'redirect_uri' => entra_redirect_uri(),
        'response_mode' => 'query',
        'scope' => 'openid profile email',
        'state' => $state,
        'nonce' => $nonce,
        'code_challenge' => base64url_encode(hash('sha256', $verifier, true)),
        'code_challenge_method' => 'S256',
        'prompt' => 'select_account',
    ];

    return entra_authority() . '/oauth2/v2.0/authorize?' . http_build_query($params);
}

/**
 * Handles the redirect back from Entra. Returns validated ID token claims.
 */
function entra_handle_callback(): array
{
    $oidc = $_SESSION['oidc'] ?? null;
    unset($_SESSION['oidc']);

    if ($oidc === null || $oidc['expires'] < time()) {
        throw new RuntimeException('Login session expired.');
    }

    if (isset($_GET['error'])) {
        throw new RuntimeException('Entra: ' . get_str('error') . ' ' . get_str('error_description', 500));
    }

    if (!hash_equals($oidc['state'], get_str('state'))) {
        throw new RuntimeException('Invalid state.');
    }

    $code = get_str('code', 4000);

    if ($code === '') {
        throw new RuntimeException('Missing code.');
    }

    [$status, , $json] = http_request(
        'POST',
        entra_authority() . '/oauth2/v2.0/token',
        ['Content-Type: application/x-www-form-urlencoded'],
        http_build_query([
            'client_id' => setting('entra_client_id'),
            'client_secret' => setting('entra_client_secret'),
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => entra_redirect_uri(),
            'code_verifier' => $oidc['verifier'],
            'scope' => 'openid profile email',
        ])
    );

    if ($status !== 200 || empty($json['id_token'])) {
        throw new RuntimeException('Token exchange failed (' . $status . ').');
    }

    $claims = jwt_verify_entra((string) $json['id_token']);

    if (!hash_equals($oidc['nonce'], (string) ($claims['nonce'] ?? ''))) {
        throw new RuntimeException('Invalid nonce.');
    }

    return $claims;
}

/**
 * Verifies an Entra ID token: RS256 signature against tenant JWKS and standard claims.
 */
function jwt_verify_entra(string $jwt): array
{
    $parts = explode('.', $jwt);

    if (count($parts) !== 3) {
        throw new RuntimeException('Malformed token.');
    }

    $header = json_decode((string) base64url_decode($parts[0]), true);
    $claims = json_decode((string) base64url_decode($parts[1]), true);
    $signature = base64url_decode($parts[2]);

    if (!is_array($header) || !is_array($claims) || $signature === false) {
        throw new RuntimeException('Malformed token.');
    }

    if (($header['alg'] ?? '') !== 'RS256' || empty($header['kid'])) {
        throw new RuntimeException('Unsupported token algorithm.');
    }

    $pem = entra_signing_key((string) $header['kid']);
    $valid = openssl_verify($parts[0] . '.' . $parts[1], $signature, $pem, OPENSSL_ALGO_SHA256);

    if ($valid !== 1) {
        throw new RuntimeException('Invalid token signature.');
    }

    $tenant = setting('entra_tenant_id');
    $now = time();
    $skew = 300;

    if (($claims['iss'] ?? '') !== 'https://login.microsoftonline.com/' . $tenant . '/v2.0') {
        throw new RuntimeException('Invalid issuer.');
    }

    if (($claims['aud'] ?? '') !== setting('entra_client_id')) {
        throw new RuntimeException('Invalid audience.');
    }

    if (strcasecmp((string) ($claims['tid'] ?? ''), $tenant) !== 0) {
        throw new RuntimeException('Invalid tenant.');
    }

    if ((int) ($claims['exp'] ?? 0) < $now - $skew || (int) ($claims['nbf'] ?? 0) > $now + $skew) {
        throw new RuntimeException('Token expired or not yet valid.');
    }

    if (!is_guid((string) ($claims['oid'] ?? ''))) {
        throw new RuntimeException('Missing oid claim.');
    }

    return $claims;
}

function entra_signing_key(string $kid): string
{
    $url = entra_authority() . '/discovery/v2.0/keys';
    [$status, , $json] = http_request('GET', $url);

    if ($status !== 200 || !isset($json['keys'])) {
        throw new RuntimeException('Could not fetch signing keys.');
    }

    foreach ($json['keys'] as $key) {
        if (($key['kid'] ?? '') === $kid && !empty($key['x5c'][0])) {
            $cert = "-----BEGIN CERTIFICATE-----\n"
                . chunk_split((string) $key['x5c'][0], 64, "\n")
                . "-----END CERTIFICATE-----\n";
            $public = openssl_pkey_get_public($cert);

            if ($public === false) {
                break;
            }

            return (string) openssl_pkey_get_details($public)['key'];
        }
    }

    throw new RuntimeException('Signing key not found.');
}

function graph_token(): string
{
    static $token = null;
    static $expires = 0;

    if ($token !== null && $expires > time() + 60) {
        return $token;
    }

    [$status, , $json] = http_request(
        'POST',
        entra_authority() . '/oauth2/v2.0/token',
        ['Content-Type: application/x-www-form-urlencoded'],
        http_build_query([
            'client_id' => setting('entra_client_id'),
            'client_secret' => setting('entra_client_secret'),
            'grant_type' => 'client_credentials',
            'scope' => 'https://graph.microsoft.com/.default',
        ])
    );

    if ($status !== 200 || empty($json['access_token'])) {
        $error = $json['error_description'] ?? ('HTTP ' . $status);
        throw new RuntimeException('Graph token failed: ' . $error);
    }

    $token = (string) $json['access_token'];
    $expires = time() + (int) ($json['expires_in'] ?? 3600);

    return $token;
}

function graph_request(string $method, string $url, ?array $body = null): array
{
    if (!str_starts_with($url, 'https://')) {
        $url = 'https://graph.microsoft.com/v1.0' . $url;
    }

    $headers = [
        'Authorization: Bearer ' . graph_token(),
        'Accept: application/json',
        'ConsistencyLevel: eventual',
    ];

    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }

    [$status, , $json] = http_request(
        $method,
        $url,
        $headers,
        $body !== null ? json_encode($body) : null,
        30
    );

    if ($status < 200 || $status >= 300 || $json === null) {
        $message = $json['error']['message'] ?? ('HTTP ' . $status);
        throw new RuntimeException('Graph: ' . $message);
    }

    return $json;
}

/**
 * Returns all user members (transitive) of a group: oid => user data.
 */
function entra_group_users(string $groupId): array
{
    $url = '/groups/' . rawurlencode($groupId)
        . '/transitiveMembers/microsoft.graph.user?$select=id,accountEnabled,userPrincipalName,displayName,mail&$top=999';
    $users = [];
    $pages = 0;

    while ($url !== null && $pages < 200) {
        $json = graph_request('GET', $url);

        foreach ($json['value'] ?? [] as $member) {
            if (!empty($member['id'])) {
                $users[strtolower((string) $member['id'])] = $member;
            }
        }

        $next = $json['@odata.nextLink'] ?? null;

        // Never send the Graph token anywhere but Microsoft Graph.
        $url = (is_string($next) && str_starts_with($next, 'https://graph.microsoft.com/')) ? $next : null;
        $pages++;
    }

    return $users;
}

/**
 * Which of $groupIds the user is (transitively) a member of.
 */
function entra_check_member_groups(string $oid, array $groupIds): array
{
    $groupIds = array_values(array_unique(array_filter($groupIds, 'is_guid')));

    if ($groupIds === []) {
        return [];
    }

    $result = [];

    foreach (array_chunk($groupIds, 20) as $chunk) {
        $json = graph_request('POST', '/users/' . rawurlencode($oid) . '/checkMemberGroups', ['groupIds' => $chunk]);
        $result = array_merge($result, array_map('strtolower', $json['value'] ?? []));
    }

    return $result;
}

function entra_relevant_groups(): array
{
    $groups = [setting('entra_access_group_id'), setting('entra_admin_group_id')];

    foreach (profiles_all() as $profile) {
        if (!empty($profile['entra_group_id'])) {
            $groups[] = $profile['entra_group_id'];
        }
    }

    return array_values(array_unique(array_filter(array_map('strtolower', $groups), 'is_guid')));
}

/**
 * Creates or updates the local record for an Entra user after sign-in.
 * Returns the user row, or throws if the user is not allowed.
 */
function entra_provision_user(array $claims): array
{
    $oid = strtolower((string) $claims['oid']);
    $memberOf = entra_check_member_groups($oid, entra_relevant_groups());

    if (!in_array(strtolower(setting('entra_access_group_id')), $memberOf, true)) {
        audit('login_denied', 'not in access group: ' . ($claims['preferred_username'] ?? $oid), null, (string) ($claims['preferred_username'] ?? $oid));
        throw new DomainException(t('entra_not_in_group'));
    }

    $adminGroup = strtolower(setting('entra_admin_group_id'));
    $role = ($adminGroup !== '' && in_array($adminGroup, $memberOf, true)) ? 'admin' : 'user';
    $username = mb_substr((string) ($claims['preferred_username'] ?? $oid), 0, 255);
    $displayName = mb_substr((string) ($claims['name'] ?? $username), 0, 255);
    $email = isset($claims['email']) ? mb_substr((string) $claims['email'], 0, 255) : null;
    $autoProfile = profile_for_groups($memberOf);

    $existing = db_one('SELECT * FROM users WHERE entra_oid = ?', [$oid]);

    if ($existing === null) {
        db_exec(
            "INSERT INTO users (auth_source, username, display_name, email, entra_oid, role, auto_profile_id) "
            . "VALUES ('entra', ?, ?, ?, ?, ?, ?)",
            [$username, $displayName, $email, $oid, $role, $autoProfile]
        );
        $id = (int) db()->lastInsertId();
        audit('user_created', 'entra ' . $username . ' role=' . $role, $id, $username);
    } else {
        $id = (int) $existing['id'];

        if (account_block_reason($existing) !== null) {
            throw new DomainException((string) account_block_reason($existing));
        }

        db_exec(
            'UPDATE users SET username = ?, display_name = ?, email = ?, role = ?, auto_profile_id = ? WHERE id = ?',
            [$username, $displayName, $email, $role, $autoProfile, $id]
        );

        $previousProfile = $existing['auto_profile_id'] === null ? null : (int) $existing['auto_profile_id'];

        if ($previousProfile !== $autoProfile) {
            wg_bump_config_version();
        }
    }

    return db_one('SELECT * FROM users WHERE id = ?', [$id]) ?? throw new RuntimeException('User vanished.');
}
