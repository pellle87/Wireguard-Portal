<?php
declare(strict_types=1);

/*
 * Minimal WebAuthn (passkey) implementation without external libraries.
 * Supports ES256 (-7) and RS256 (-257) with attestation "none".
 */

const WEBAUTHN_FLAG_UP = 0x01;
const WEBAUTHN_FLAG_UV = 0x04;
const WEBAUTHN_FLAG_AT = 0x40;

function webauthn_rp_id(): string
{
    return (string) parse_url(config()['base_url'], PHP_URL_HOST);
}

function webauthn_origin(): string
{
    $parts = parse_url(config()['base_url']);
    $origin = $parts['scheme'] . '://' . $parts['host'];

    if (isset($parts['port'])) {
        $origin .= ':' . $parts['port'];
    }

    return $origin;
}

function webauthn_new_challenge(string $purpose): string
{
    $challenge = random_bytes(32);
    $_SESSION['webauthn'][$purpose] = [
        'challenge' => base64url_encode($challenge),
        'expires' => time() + 300,
    ];

    return base64url_encode($challenge);
}

function webauthn_take_challenge(string $purpose): ?string
{
    $entry = $_SESSION['webauthn'][$purpose] ?? null;
    unset($_SESSION['webauthn'][$purpose]);

    if ($entry === null || $entry['expires'] < time()) {
        return null;
    }

    return $entry['challenge'];
}

function webauthn_user_handle(array $user): string
{
    if (!empty($user['webauthn_handle'])) {
        return $user['webauthn_handle'];
    }

    $handle = random_token(32);
    db_exec('UPDATE users SET webauthn_handle = ? WHERE id = ?', [$handle, $user['id']]);

    return $handle;
}

function webauthn_registration_options(array $user): array
{
    $exclude = [];

    foreach (db_all('SELECT credential_id FROM webauthn_credentials WHERE user_id = ?', [$user['id']]) as $row) {
        $exclude[] = ['type' => 'public-key', 'id' => $row['credential_id']];
    }

    return [
        'challenge' => webauthn_new_challenge('register'),
        'rp' => ['name' => setting('app_name'), 'id' => webauthn_rp_id()],
        'user' => [
            'id' => webauthn_user_handle($user),
            'name' => $user['username'],
            'displayName' => $user['display_name'] ?: $user['username'],
        ],
        'pubKeyCredParams' => [
            ['type' => 'public-key', 'alg' => -7],
            ['type' => 'public-key', 'alg' => -257],
        ],
        'authenticatorSelection' => [
            'residentKey' => 'required',
            'requireResidentKey' => true,
            'userVerification' => 'required',
        ],
        'attestation' => 'none',
        'timeout' => 120000,
        'excludeCredentials' => $exclude,
    ];
}

/**
 * Verifies a registration response and stores the credential.
 */
function webauthn_register(array $user, array $response, string $name): void
{
    $challenge = webauthn_take_challenge('register');

    if ($challenge === null) {
        throw new RuntimeException('Challenge expired.');
    }

    $clientDataJson = base64url_decode((string) ($response['clientDataJSON'] ?? ''));
    $attestation = base64url_decode((string) ($response['attestationObject'] ?? ''));

    if ($clientDataJson === false || $attestation === false) {
        throw new RuntimeException('Invalid encoding.');
    }

    webauthn_check_client_data($clientDataJson, 'webauthn.create', $challenge);

    $offset = 0;
    $attObj = cbor_decode($attestation, $offset);

    if (!is_array($attObj) || !isset($attObj['authData'])) {
        throw new RuntimeException('Invalid attestation object.');
    }

    $authData = webauthn_parse_auth_data((string) $attObj['authData']);

    if (($authData['flags'] & WEBAUTHN_FLAG_AT) === 0 || $authData['credentialId'] === null) {
        throw new RuntimeException('No attested credential data.');
    }

    $credentialId = base64url_encode($authData['credentialId']);
    $exists = db_value('SELECT id FROM webauthn_credentials WHERE credential_id = ?', [$credentialId]);

    if ($exists !== null) {
        throw new RuntimeException('Credential already registered.');
    }

    $pem = cose_to_pem($authData['coseKey']);

    db_exec(
        'INSERT INTO webauthn_credentials (user_id, credential_id, public_key_pem, sign_count, name) VALUES (?, ?, ?, ?, ?)',
        [$user['id'], $credentialId, $pem, $authData['signCount'], $name]
    );
}

function webauthn_login_options(): array
{
    return [
        'challenge' => webauthn_new_challenge('login'),
        'rpId' => webauthn_rp_id(),
        'userVerification' => 'required',
        'timeout' => 120000,
        'allowCredentials' => [],
    ];
}

/**
 * Verifies an assertion. Returns the user row on success.
 */
function webauthn_login(array $response): array
{
    $challenge = webauthn_take_challenge('login');

    if ($challenge === null) {
        throw new RuntimeException('Challenge expired.');
    }

    $credentialId = (string) ($response['id'] ?? '');
    $credential = db_one('SELECT * FROM webauthn_credentials WHERE credential_id = ?', [$credentialId]);

    if ($credential === null) {
        throw new RuntimeException('Unknown credential.');
    }

    $clientDataJson = base64url_decode((string) ($response['clientDataJSON'] ?? ''));
    $authDataRaw = base64url_decode((string) ($response['authenticatorData'] ?? ''));
    $signature = base64url_decode((string) ($response['signature'] ?? ''));

    if ($clientDataJson === false || $authDataRaw === false || $signature === false) {
        throw new RuntimeException('Invalid encoding.');
    }

    webauthn_check_client_data($clientDataJson, 'webauthn.get', $challenge);
    $authData = webauthn_parse_auth_data($authDataRaw);

    $signed = $authDataRaw . hash('sha256', $clientDataJson, true);
    $valid = openssl_verify($signed, $signature, $credential['public_key_pem'], OPENSSL_ALGO_SHA256);

    if ($valid !== 1) {
        throw new RuntimeException('Invalid signature.');
    }

    $stored = (int) $credential['sign_count'];
    $newCount = $authData['signCount'];

    if ($stored > 0 && $newCount > 0 && $newCount <= $stored) {
        throw new RuntimeException('Signature counter did not increase (possible cloned authenticator).');
    }

    db_exec(
        'UPDATE webauthn_credentials SET sign_count = ?, last_used_at = NOW() WHERE id = ?',
        [$newCount, $credential['id']]
    );

    $user = db_one('SELECT * FROM users WHERE id = ?', [$credential['user_id']]);

    if ($user === null) {
        throw new RuntimeException('User not found.');
    }

    return $user;
}

function webauthn_check_client_data(string $json, string $type, string $challenge): void
{
    $data = json_decode($json, true);

    if (!is_array($data)) {
        throw new RuntimeException('Invalid client data.');
    }

    if (($data['type'] ?? '') !== $type) {
        throw new RuntimeException('Wrong client data type.');
    }

    if (!hash_equals($challenge, (string) ($data['challenge'] ?? ''))) {
        throw new RuntimeException('Challenge mismatch.');
    }

    if (($data['origin'] ?? '') !== webauthn_origin()) {
        throw new RuntimeException('Origin mismatch.');
    }
}

function webauthn_parse_auth_data(string $data): array
{
    if (strlen($data) < 37) {
        throw new RuntimeException('Authenticator data too short.');
    }

    $rpIdHash = substr($data, 0, 32);

    if (!hash_equals(hash('sha256', webauthn_rp_id(), true), $rpIdHash)) {
        throw new RuntimeException('RP ID mismatch.');
    }

    $flags = ord($data[32]);

    if (($flags & WEBAUTHN_FLAG_UP) === 0 || ($flags & WEBAUTHN_FLAG_UV) === 0) {
        throw new RuntimeException('User presence/verification missing.');
    }

    $signCount = unpack('N', substr($data, 33, 4))[1];
    $result = [
        'flags' => $flags,
        'signCount' => $signCount,
        'credentialId' => null,
        'coseKey' => null,
    ];

    if (($flags & WEBAUTHN_FLAG_AT) !== 0) {
        $length = unpack('n', substr($data, 53, 2))[1];
        $result['credentialId'] = substr($data, 55, $length);
        $offset = 55 + $length;
        $result['coseKey'] = cbor_decode($data, $offset);
    }

    return $result;
}

/**
 * Decodes one CBOR item starting at $offset (advances $offset).
 */
function cbor_decode(string $data, int &$offset): mixed
{
    if ($offset >= strlen($data)) {
        throw new RuntimeException('CBOR: unexpected end of data.');
    }

    $initial = ord($data[$offset]);
    $offset++;
    $major = $initial >> 5;
    $info = $initial & 0x1f;

    if ($major === 7) {
        return match ($info) {
            20 => false,
            21 => true,
            22, 23 => null,
            default => throw new RuntimeException('CBOR: unsupported simple value.'),
        };
    }

    $value = cbor_read_length($data, $offset, $info);

    switch ($major) {
        case 0:
            return $value;
        case 1:
            return -1 - $value;
        case 2:
        case 3:
            $bytes = substr($data, $offset, $value);

            if (strlen($bytes) !== $value) {
                throw new RuntimeException('CBOR: truncated string.');
            }

            $offset += $value;

            return $bytes;
        case 4:
            $items = [];

            for ($i = 0; $i < $value; $i++) {
                $items[] = cbor_decode($data, $offset);
            }

            return $items;
        case 5:
            $map = [];

            for ($i = 0; $i < $value; $i++) {
                $key = cbor_decode($data, $offset);
                $map[$key] = cbor_decode($data, $offset);
            }

            return $map;
        default:
            throw new RuntimeException('CBOR: unsupported major type.');
    }
}

function cbor_read_length(string $data, int &$offset, int $info): int
{
    if ($info < 24) {
        return $info;
    }

    $sizes = [24 => 1, 25 => 2, 26 => 4, 27 => 8];

    if (!isset($sizes[$info])) {
        throw new RuntimeException('CBOR: indefinite lengths are not supported.');
    }

    $size = $sizes[$info];
    $bytes = substr($data, $offset, $size);

    if (strlen($bytes) !== $size) {
        throw new RuntimeException('CBOR: truncated length.');
    }

    $offset += $size;
    $value = 0;

    foreach (str_split($bytes) as $byte) {
        $value = ($value << 8) | ord($byte);
    }

    return $value;
}

/**
 * Converts a COSE public key (EC2 P-256 or RSA) to PEM.
 */
function cose_to_pem(mixed $cose): string
{
    if (!is_array($cose) || !isset($cose[1], $cose[3])) {
        throw new RuntimeException('Invalid COSE key.');
    }

    $kty = $cose[1];
    $alg = $cose[3];

    if ($kty === 2 && $alg === -7) {
        $x = (string) ($cose[-2] ?? '');
        $y = (string) ($cose[-3] ?? '');

        if (($cose[-1] ?? null) !== 1 || strlen($x) !== 32 || strlen($y) !== 32) {
            throw new RuntimeException('Unsupported EC key.');
        }

        $prefix = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200');
        $der = $prefix . "\x04" . $x . $y;
    } elseif ($kty === 3 && $alg === -257) {
        $n = (string) ($cose[-1] ?? '');
        $e = (string) ($cose[-2] ?? '');

        if ($n === '' || $e === '') {
            throw new RuntimeException('Invalid RSA key.');
        }

        $rsaKey = der_sequence(der_integer($n) . der_integer($e));
        $algorithm = der_sequence(hex2bin('06092a864886f70d0101010500'));
        $der = der_sequence($algorithm . der_tlv(0x03, "\x00" . $rsaKey));
    } else {
        throw new RuntimeException('Unsupported key algorithm.');
    }

    return "-----BEGIN PUBLIC KEY-----\n"
        . chunk_split(base64_encode($der), 64, "\n")
        . "-----END PUBLIC KEY-----\n";
}

function der_length(int $length): string
{
    if ($length < 0x80) {
        return chr($length);
    }

    $bytes = ltrim(pack('N', $length), "\x00");

    return chr(0x80 | strlen($bytes)) . $bytes;
}

function der_tlv(int $tag, string $value): string
{
    return chr($tag) . der_length(strlen($value)) . $value;
}

function der_sequence(string $content): string
{
    return der_tlv(0x30, $content);
}

function der_integer(string $bytes): string
{
    $bytes = ltrim($bytes, "\x00");

    if ($bytes === '' || (ord($bytes[0]) & 0x80) !== 0) {
        $bytes = "\x00" . $bytes;
    }

    return der_tlv(0x02, $bytes);
}
