<?php
declare(strict_types=1);

/*
 * Generic OpenID Connect sign-in: Pocket ID, Authentik, Keycloak, Authelia,
 * Zitadel, Kanidm and other standard providers.
 *
 * - Authorization code flow with PKCE (S256), state and nonce
 * - Endpoints and signing keys come from the provider's discovery document
 * - ID tokens signed with RS256/384/512, ES256/384 or EdDSA (Ed25519)
 * - Access and admin rights, and access profiles, from the groups claim
 * - When the provider issues a refresh token, a background check disables
 *   users whose account was disabled, deleted or removed from the access
 *   group at the provider
 *
 * Client setup at the provider:
 *   Redirect URI: <base_url>/auth/oidc_callback.php
 *   Scopes:       openid profile email groups (plus offline_access where the
 *                 provider needs it to issue refresh tokens)
 */

const OIDC_CACHE_TTL = 3600;
const OIDC_CLOCK_SKEW = 300;
const OIDC_DISABLED_PREFIX = '[oidc] ';
const OIDC_ALGORITHMS = ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'EdDSA'];

function oidc_enabled(): bool
{
    return setting_bool('oidc_enabled')
        && oidc_issuer() !== ''
        && setting('oidc_client_id') !== '';
}

function oidc_issuer(): string
{
    return rtrim(trim(setting('oidc_issuer')), '/');
}

function oidc_redirect_uri(): string
{
    return url('auth/oidc_callback.php');
}

function oidc_label(): string
{
    return setting('oidc_button_label') ?: 'SSO';
}

/**
 * The provider's discovery document, cached for an hour.
 */
function oidc_discovery(bool $refresh = false): array
{
    $cache = json_decode(setting('oidc_discovery_cache'), true);
    $issuer = oidc_issuer();

    if (!$refresh && is_array($cache) && ($cache['_for'] ?? '') === $issuer && ($cache['_at'] ?? 0) > time() - OIDC_CACHE_TTL) {
        return $cache;
    }

    if (!str_starts_with($issuer, 'https://')) {
        throw new RuntimeException('The issuer must be an https:// URL.');
    }

    [$status, , $json] = http_request('GET', $issuer . '/.well-known/openid-configuration', ['Accept: application/json']);

    if ($status !== 200 || $json === null) {
        throw new RuntimeException('Discovery failed (HTTP ' . $status . ').');
    }

    // The document must describe exactly this issuer (OIDC Discovery §4.3).
    if (rtrim((string) ($json['issuer'] ?? ''), '/') !== $issuer) {
        throw new RuntimeException('The discovery document is for another issuer: ' . ($json['issuer'] ?? '–'));
    }

    foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $key) {
        if (!str_starts_with((string) ($json[$key] ?? ''), 'https://')) {
            throw new RuntimeException('Discovery: ' . $key . ' is missing or not https.');
        }
    }

    $userinfo = (string) ($json['userinfo_endpoint'] ?? '');

    $document = [
        '_for' => $issuer,
        '_at' => time(),
        'issuer' => (string) $json['issuer'],
        'authorization_endpoint' => (string) $json['authorization_endpoint'],
        'token_endpoint' => (string) $json['token_endpoint'],
        'jwks_uri' => (string) $json['jwks_uri'],
        'userinfo_endpoint' => str_starts_with($userinfo, 'https://') ? $userinfo : '',
        'token_endpoint_auth_methods_supported' => (array) ($json['token_endpoint_auth_methods_supported'] ?? ['client_secret_basic']),
        'id_token_signing_alg_values_supported' => (array) ($json['id_token_signing_alg_values_supported'] ?? ['RS256']),
    ];

    setting_set('oidc_discovery_cache', (string) json_encode($document));

    return $document;
}

/**
 * The provider's signing keys (JWKS), cached for an hour.
 */
function oidc_jwks(bool $refresh = false): array
{
    $cache = json_decode(setting('oidc_jwks_cache'), true);
    $issuer = oidc_issuer();

    if (!$refresh && is_array($cache) && ($cache['_for'] ?? '') === $issuer && ($cache['_at'] ?? 0) > time() - OIDC_CACHE_TTL) {
        return $cache['keys'];
    }

    [$status, , $json] = http_request('GET', oidc_discovery()['jwks_uri'], ['Accept: application/json']);

    if ($status !== 200 || !isset($json['keys']) || !is_array($json['keys'])) {
        throw new RuntimeException('Could not fetch the signing keys (HTTP ' . $status . ').');
    }

    $keys = array_values(array_filter($json['keys'], 'is_array'));
    setting_set('oidc_jwks_cache', (string) json_encode(['_for' => $issuer, '_at' => time(), 'keys' => $keys]));

    return $keys;
}

function oidc_scopes(): string
{
    $scopes = preg_split('/\s+/', trim(setting('oidc_scopes'))) ?: [];
    $scopes = array_filter($scopes, fn ($s) => preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/', $s));

    if (!in_array('openid', $scopes, true)) {
        array_unshift($scopes, 'openid');
    }

    return implode(' ', array_unique($scopes));
}

function oidc_authorize_url(): string
{
    $state = random_token();
    $nonce = random_token();
    $verifier = random_token(48);

    $_SESSION['oidc_login'] = [
        'state' => $state,
        'nonce' => $nonce,
        'verifier' => $verifier,
        'expires' => time() + 600,
    ];

    $params = [
        'client_id' => setting('oidc_client_id'),
        'response_type' => 'code',
        'redirect_uri' => oidc_redirect_uri(),
        'scope' => oidc_scopes(),
        'state' => $state,
        'nonce' => $nonce,
        'code_challenge' => base64url_encode(hash('sha256', $verifier, true)),
        'code_challenge_method' => 'S256',
    ];

    $endpoint = oidc_discovery()['authorization_endpoint'];

    return $endpoint . (str_contains($endpoint, '?') ? '&' : '?') . http_build_query($params);
}

/**
 * POST to the token endpoint with the configured client authentication.
 * Without a client secret the portal acts as a public client (PKCE only).
 */
function oidc_token_request(array $params): array
{
    $discovery = oidc_discovery();
    $clientId = setting('oidc_client_id');
    $secret = setting('oidc_client_secret');
    $headers = ['Content-Type: application/x-www-form-urlencoded', 'Accept: application/json'];

    if ($secret === '') {
        $params['client_id'] = $clientId;
    } elseif (in_array('client_secret_basic', $discovery['token_endpoint_auth_methods_supported'], true)) {
        $headers[] = 'Authorization: Basic ' . base64_encode(rawurlencode($clientId) . ':' . rawurlencode($secret));
    } else {
        $params['client_id'] = $clientId;
        $params['client_secret'] = $secret;
    }

    [$status, , $json] = http_request('POST', $discovery['token_endpoint'], $headers, http_build_query($params));

    return [$status, $json ?? []];
}

/**
 * Handles the redirect back from the provider.
 * Returns [claims (ID token + userinfo), refresh token or null].
 */
function oidc_handle_callback(): array
{
    $login = $_SESSION['oidc_login'] ?? null;
    unset($_SESSION['oidc_login']);

    if ($login === null || $login['expires'] < time()) {
        throw new RuntimeException('Login session expired.');
    }

    if (isset($_GET['error'])) {
        throw new RuntimeException('Provider: ' . get_str('error') . ' ' . get_str('error_description', 500));
    }

    if (!hash_equals($login['state'], get_str('state', 200))) {
        throw new RuntimeException('Invalid state.');
    }

    $code = get_str('code', 4000);

    if ($code === '') {
        throw new RuntimeException('Missing code.');
    }

    [$status, $tokens] = oidc_token_request([
        'grant_type' => 'authorization_code',
        'code' => $code,
        'redirect_uri' => oidc_redirect_uri(),
        'code_verifier' => $login['verifier'],
    ]);

    if ($status !== 200 || empty($tokens['id_token'])) {
        throw new RuntimeException('Token exchange failed (HTTP ' . $status . ' ' . ($tokens['error'] ?? '') . ').');
    }

    $claims = oidc_verify_id_token((string) $tokens['id_token'], $login['nonce']);
    $claims = oidc_with_userinfo($claims, (string) ($tokens['access_token'] ?? ''));
    $refresh = isset($tokens['refresh_token']) ? (string) $tokens['refresh_token'] : null;

    return [$claims, $refresh];
}

/**
 * Adds the userinfo response when the ID token lacks the groups claim
 * (some providers only put groups in userinfo).
 */
function oidc_with_userinfo(array $claims, string $accessToken): array
{
    $groupsClaim = setting('oidc_groups_claim') ?: 'groups';
    $endpoint = oidc_discovery()['userinfo_endpoint'];

    if (array_key_exists($groupsClaim, $claims) || $accessToken === '' || $endpoint === '') {
        return $claims;
    }

    [$status, , $json] = http_request('GET', $endpoint, ['Authorization: Bearer ' . $accessToken, 'Accept: application/json']);

    // userinfo must be about the same user (OIDC Core §5.3.2).
    if ($status === 200 && is_array($json) && ($json['sub'] ?? null) === $claims['sub']) {
        return $claims + $json;
    }

    return $claims;
}

/**
 * Verifies an ID token: signature against the provider's JWKS and the
 * standard claims. $nonce is null for tokens from a refresh.
 */
function oidc_verify_id_token(string $jwt, ?string $nonce): array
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

    $alg = (string) ($header['alg'] ?? '');

    if (!in_array($alg, OIDC_ALGORITHMS, true)) {
        throw new RuntimeException('Unsupported token algorithm: ' . $alg);
    }

    $kid = isset($header['kid']) ? (string) $header['kid'] : null;
    $key = oidc_find_key(oidc_jwks(), $kid, $alg);

    // Unknown key id: the provider may have rotated its keys.
    if ($key === null) {
        $key = oidc_find_key(oidc_jwks(true), $kid, $alg);
    }

    if ($key === null) {
        throw new RuntimeException('Signing key not found.');
    }

    if (!jwt_signature_valid($alg, $parts[0] . '.' . $parts[1], $signature, $key)) {
        throw new RuntimeException('Invalid token signature.');
    }

    $clientId = setting('oidc_client_id');
    $audience = $claims['aud'] ?? null;
    $audiences = is_array($audience) ? $audience : [$audience];
    $now = time();

    if (($claims['iss'] ?? '') !== oidc_discovery()['issuer']) {
        throw new RuntimeException('Invalid issuer.');
    }

    if (!in_array($clientId, $audiences, true)) {
        throw new RuntimeException('Invalid audience.');
    }

    if (count($audiences) > 1 && ($claims['azp'] ?? '') !== $clientId) {
        throw new RuntimeException('Invalid authorized party.');
    }

    if ((int) ($claims['exp'] ?? 0) < $now - OIDC_CLOCK_SKEW || (int) ($claims['nbf'] ?? 0) > $now + OIDC_CLOCK_SKEW) {
        throw new RuntimeException('Token expired or not yet valid.');
    }

    if ($nonce !== null && !hash_equals($nonce, (string) ($claims['nonce'] ?? ''))) {
        throw new RuntimeException('Invalid nonce.');
    }

    $sub = (string) ($claims['sub'] ?? '');

    if ($sub === '' || strlen($sub) > 255) {
        throw new RuntimeException('Missing or invalid sub claim.');
    }

    return $claims;
}

/**
 * Picks the JWK for a token. Without a kid, the only key of the right type is used.
 */
function oidc_find_key(array $keys, ?string $kid, string $alg): ?array
{
    $type = match (true) {
        str_starts_with($alg, 'RS') => 'RSA',
        str_starts_with($alg, 'ES') => 'EC',
        default => 'OKP',
    };

    $candidates = array_values(array_filter($keys, function ($key) use ($type, $alg) {
        return ($key['kty'] ?? '') === $type
            && (!isset($key['use']) || $key['use'] === 'sig')
            && (!isset($key['alg']) || $key['alg'] === $alg);
    }));

    if ($kid !== null) {
        foreach ($candidates as $key) {
            if (($key['kid'] ?? null) === $kid) {
                return $key;
            }
        }

        return null;
    }

    return count($candidates) === 1 ? $candidates[0] : null;
}

/**
 * Verifies a JWS signature with a JWK.
 */
function jwt_signature_valid(string $alg, string $data, string $signature, array $jwk): bool
{
    if ($alg === 'EdDSA') {
        $public = base64url_decode((string) ($jwk['x'] ?? ''));

        return ($jwk['crv'] ?? '') === 'Ed25519'
            && is_string($public)
            && strlen($public) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            && strlen($signature) === SODIUM_CRYPTO_SIGN_BYTES
            && sodium_crypto_sign_verify_detached($signature, $data, $public);
    }

    $hash = match (substr($alg, 2)) {
        '256' => OPENSSL_ALGO_SHA256,
        '384' => OPENSSL_ALGO_SHA384,
        default => OPENSSL_ALGO_SHA512,
    };

    if (str_starts_with($alg, 'ES')) {
        $curve = $alg === 'ES256' ? 'P-256' : 'P-384';
        $size = $alg === 'ES256' ? 32 : 48;

        if (($jwk['crv'] ?? '') !== $curve || strlen($signature) !== 2 * $size) {
            return false;
        }

        $signature = ecdsa_raw_to_der($signature, $size);
    }

    $pem = jwk_to_pem($jwk);

    return $pem !== null && openssl_verify($data, $signature, $pem, $hash) === 1;
}

/**
 * Converts an RSA or EC public JWK to PEM (SubjectPublicKeyInfo).
 */
function jwk_to_pem(array $jwk): ?string
{
    if (!empty($jwk['x5c'][0]) && is_string($jwk['x5c'][0])) {
        $cert = "-----BEGIN CERTIFICATE-----\n" . chunk_split($jwk['x5c'][0], 64, "\n") . "-----END CERTIFICATE-----\n";
        $public = openssl_pkey_get_public($cert);

        return $public === false ? null : (string) openssl_pkey_get_details($public)['key'];
    }

    if (($jwk['kty'] ?? '') === 'RSA') {
        $n = base64url_decode((string) ($jwk['n'] ?? ''));
        $e = base64url_decode((string) ($jwk['e'] ?? ''));

        if (!is_string($n) || !is_string($e) || strlen($n) < 256) {
            return null;
        }

        $rsaKey = der_sequence(der_integer($n) . der_integer($e));
        $algorithm = der_sequence("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" . "\x05\x00");
        $der = der_sequence($algorithm . der_bit_string($rsaKey));
    } elseif (($jwk['kty'] ?? '') === 'EC') {
        $curves = [
            'P-256' => ["\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", 32],
            'P-384' => ["\x06\x05\x2b\x81\x04\x00\x22", 48],
        ];
        $curve = $curves[$jwk['crv'] ?? ''] ?? null;
        $x = base64url_decode((string) ($jwk['x'] ?? ''));
        $y = base64url_decode((string) ($jwk['y'] ?? ''));

        if ($curve === null || !is_string($x) || !is_string($y) || strlen($x) !== $curve[1] || strlen($y) !== $curve[1]) {
            return null;
        }

        $algorithm = der_sequence("\x06\x07\x2a\x86\x48\xce\x3d\x02\x01" . $curve[0]);
        $der = der_sequence($algorithm . der_bit_string("\x04" . $x . $y));
    } else {
        return null;
    }

    return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
}

// der_length(), der_tlv(), der_sequence() and der_integer() are shared with webauthn.php.

function der_bit_string(string $bytes): string
{
    return der_tlv(0x03, "\x00" . $bytes);
}

/**
 * JWS ECDSA signatures are R || S; OpenSSL wants an ASN.1 sequence.
 */
function ecdsa_raw_to_der(string $signature, int $size): string
{
    return der_sequence(der_integer(substr($signature, 0, $size)) . der_integer(substr($signature, $size)));
}

/**
 * Group names from the configured claim (array or space/comma separated string).
 */
function oidc_groups(array $claims): array
{
    $value = $claims[setting('oidc_groups_claim') ?: 'groups'] ?? [];

    if (is_string($value)) {
        $value = preg_split('/[\s,]+/', $value) ?: [];
    }

    if (!is_array($value)) {
        return [];
    }

    $groups = [];

    foreach ($value as $group) {
        if (is_string($group) && $group !== '' && strlen($group) <= 191) {
            $groups[] = mb_strtolower($group);
        }
    }

    return array_values(array_unique($groups));
}

/**
 * Remembers group names seen at sign-in, as suggestions when linking
 * profiles to groups (at most 500).
 */
function oidc_remember_groups(array $groups): void
{
    $seen = json_decode(setting('oidc_seen_groups'), true);
    $seen = is_array($seen) ? $seen : [];
    $merged = array_values(array_unique(array_merge($seen, $groups)));
    sort($merged);

    if ($merged !== $seen) {
        setting_set('oidc_seen_groups', (string) json_encode(array_slice($merged, 0, 500)));
    }
}

function oidc_seen_groups(): array
{
    $seen = json_decode(setting('oidc_seen_groups'), true);

    return is_array($seen) ? array_values(array_filter($seen, 'is_string')) : [];
}

function oidc_in_group(array $groups, string $setting): bool
{
    $wanted = mb_strtolower(trim(setting($setting)));

    return $wanted !== '' && in_array($wanted, $groups, true);
}

/**
 * Empty access group = every user the provider lets through.
 */
function oidc_has_access(array $groups): bool
{
    return trim(setting('oidc_access_group')) === '' || oidc_in_group($groups, 'oidc_access_group');
}

/**
 * Ids of all profiles linked to at least one of the OIDC groups.
 */
function profiles_for_oidc_groups(array $groups): array
{
    if ($groups === []) {
        return [];
    }

    $placeholders = implode(', ', array_fill(0, count($groups), '?'));
    $rows = db_all(
        'SELECT DISTINCT profile_id FROM profile_oidc_groups WHERE LOWER(group_name) IN (' . $placeholders . ')',
        $groups
    );

    return array_map('intval', array_column($rows, 'profile_id'));
}

function profile_oidc_groups(int $profileId): array
{
    return array_column(
        db_all('SELECT group_name FROM profile_oidc_groups WHERE profile_id = ? ORDER BY group_name', [$profileId]),
        'group_name'
    );
}

/**
 * Creates or updates the local record for an OIDC user after sign-in.
 * Returns the user row, or throws DomainException if the user is not allowed.
 */
function oidc_provision_user(array $claims, ?string $refreshToken): array
{
    $sub = (string) $claims['sub'];
    $groups = oidc_groups($claims);
    oidc_remember_groups($groups);
    $usernameClaim = setting('oidc_username_claim') ?: 'preferred_username';
    $username = (string) ($claims[$usernameClaim] ?? $claims['preferred_username'] ?? $claims['email'] ?? $sub);
    $username = mb_substr($username !== '' ? $username : $sub, 0, 255);

    if (!oidc_has_access($groups)) {
        audit('login_denied', 'oidc: not in access group: ' . $username, null, $username);
        throw new DomainException(t('oidc_not_in_group'));
    }

    $role = oidc_in_group($groups, 'oidc_admin_group') ? 'admin' : 'user';
    $displayName = mb_substr((string) ($claims['name'] ?? $username), 0, 255);
    $email = isset($claims['email']) && is_string($claims['email']) ? mb_substr($claims['email'], 0, 255) : null;
    $refreshEnc = $refreshToken !== null && $refreshToken !== '' ? encrypt_secret($refreshToken) : null;
    $profiles = profiles_for_oidc_groups($groups);

    $existing = db_one('SELECT * FROM users WHERE oidc_sub = ?', [$sub]);

    // Two different provider accounts can't share a username here.
    $taken = db_value(
        "SELECT id FROM users WHERE auth_source = 'oidc' AND username = ? AND id <> ?",
        [$username, $existing['id'] ?? 0]
    );

    if ($taken !== null) {
        $username = mb_substr($sub, 0, 255);
    }

    if ($existing === null) {
        db_exec(
            "INSERT INTO users (auth_source, username, display_name, email, oidc_sub, oidc_refresh_enc, oidc_checked_at, role) "
            . "VALUES ('oidc', ?, ?, ?, ?, ?, NOW(), ?)",
            [$username, $displayName, $email, $sub, $refreshEnc, $role]
        );
        $id = (int) db()->lastInsertId();
        user_set_profiles($id, 'oidc', $profiles);
        audit('user_created', 'oidc ' . $username . ' role=' . $role, $id, $username);

        return db_one('SELECT * FROM users WHERE id = ?', [$id]) ?? throw new RuntimeException('User vanished.');
    }

    $id = (int) $existing['id'];

    // Disabled by the background check: the provider accepts the user again.
    if ($existing['status'] === 'disabled' && str_starts_with((string) $existing['disabled_reason'], OIDC_DISABLED_PREFIX)) {
        db_exec("UPDATE users SET status = 'active', disabled_reason = NULL WHERE id = ?", [$id]);
        audit('user_enabled', 'oidc: accepted by the provider again', $id, $username);
        $existing = db_one('SELECT * FROM users WHERE id = ?', [$id]);
        wg_bump_config_version();
    }

    if (account_block_reason($existing) !== null) {
        throw new DomainException((string) account_block_reason($existing));
    }

    db_exec(
        'UPDATE users SET username = ?, display_name = ?, email = ?, role = ?, '
        . 'oidc_refresh_enc = COALESCE(?, oidc_refresh_enc), oidc_checked_at = NOW() WHERE id = ?',
        [$username, $displayName, $email, $role, $refreshEnc, $id]
    );

    if (user_set_profiles($id, 'oidc', $profiles) || $role !== $existing['role']) {
        wg_bump_config_version();
    }

    return db_one('SELECT * FROM users WHERE id = ?', [$id]) ?? throw new RuntimeException('User vanished.');
}

function oidc_disable_user(array $user, string $reason): void
{
    db_exec(
        "UPDATE users SET status = 'disabled', disabled_reason = ?, oidc_refresh_enc = NULL WHERE id = ?",
        [OIDC_DISABLED_PREFIX . $reason, $user['id']]
    );
    user_revoke_sessions((int) $user['id']);
    audit('user_disabled', 'oidc: ' . $reason, (int) $user['id'], 'oidc-check');
}

/**
 * Background check of OIDC users:
 *  - with a refresh token: refresh it. If the provider rejects it
 *    (account disabled/deleted, consent revoked) or the user left the access
 *    group, the user is disabled and the tunnels go off. Roles and profiles
 *    are updated from the groups.
 *  - without a refresh token: disabled after "max days without sign-in"
 *    (0 = never).
 * Network and server errors never disable anyone.
 */
function oidc_check_users(): string
{
    $users = db_all("SELECT * FROM users WHERE auth_source = 'oidc' AND status = 'active'");
    $maxDays = (int) setting('oidc_max_inactive_days', '0');
    $checked = 0;
    $disabled = 0;
    $changed = false;

    foreach ($users as $user) {
        $refresh = decrypt_secret($user['oidc_refresh_enc']);

        if ($refresh === null || $refresh === '') {
            $last = strtotime((string) ($user['last_login_at'] ?? $user['created_at']));

            if ($maxDays > 0 && $last < time() - $maxDays * 86400) {
                oidc_disable_user($user, 'no sign-in for ' . $maxDays . ' days');
                $disabled++;
                $changed = true;
            }

            continue;
        }

        try {
            [$status, $tokens] = oidc_token_request([
                'grant_type' => 'refresh_token',
                'refresh_token' => $refresh,
            ]);
        } catch (Throwable $e) {
            error_log('wgportal oidc check: ' . $e->getMessage());
            continue;
        }

        $checked++;

        if ($status === 400 && in_array($tokens['error'] ?? '', ['invalid_grant', 'unauthorized_client'], true)) {
            oidc_disable_user($user, 'rejected by the provider (' . $tokens['error'] . ')');
            $disabled++;
            $changed = true;
            continue;
        }

        if ($status !== 200) {
            continue;
        }

        $claims = ['sub' => $user['oidc_sub']];

        if (!empty($tokens['id_token'])) {
            try {
                $claims = oidc_verify_id_token((string) $tokens['id_token'], null);
            } catch (Throwable $e) {
                error_log('wgportal oidc check: ' . $e->getMessage());
                continue;
            }
        }

        if ($claims['sub'] !== $user['oidc_sub']) {
            continue;
        }

        $claims = oidc_with_userinfo($claims, (string) ($tokens['access_token'] ?? ''));
        $groupsClaim = setting('oidc_groups_claim') ?: 'groups';
        $newRefresh = (string) ($tokens['refresh_token'] ?? $refresh);

        db_exec(
            'UPDATE users SET oidc_refresh_enc = ?, oidc_checked_at = NOW() WHERE id = ?',
            [encrypt_secret($newRefresh), $user['id']]
        );

        // Without a groups claim nothing can be said about the groups.
        if (!array_key_exists($groupsClaim, $claims)) {
            continue;
        }

        $groups = oidc_groups($claims);
        oidc_remember_groups($groups);

        if (!oidc_has_access($groups)) {
            oidc_disable_user($user, 'removed from the access group');
            $disabled++;
            $changed = true;
            continue;
        }

        $role = oidc_in_group($groups, 'oidc_admin_group') ? 'admin' : 'user';

        if ($role !== $user['role']) {
            db_exec('UPDATE users SET role = ? WHERE id = ?', [$role, $user['id']]);
            $changed = true;
        }

        $changed = user_set_profiles((int) $user['id'], 'oidc', profiles_for_oidc_groups($groups)) || $changed;
    }

    if ($changed) {
        wg_bump_config_version();
    }

    return sprintf('users=%d refreshed=%d disabled=%d', count($users), $checked, $disabled);
}
