<?php
declare(strict_types=1);

function app_key(): string
{
    static $key = null;

    if ($key !== null) {
        return $key;
    }

    $raw = (string) (config()['app_key'] ?? '');

    if (str_starts_with($raw, 'base64:')) {
        $raw = (string) base64_decode(substr($raw, 7), true);
    }

    if (strlen($raw) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
        throw new RuntimeException('app_key must be 32 bytes (base64:...).');
    }

    $key = $raw;

    return $key;
}

function encrypt_secret(string $plain): string
{
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $cipher = sodium_crypto_secretbox($plain, $nonce, app_key());

    return 'v1:' . base64_encode($nonce . $cipher);
}

function decrypt_secret(?string $stored): ?string
{
    if ($stored === null || !str_starts_with($stored, 'v1:')) {
        return null;
    }

    $raw = base64_decode(substr($stored, 3), true);

    if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
        return null;
    }

    $nonce = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $cipher = substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $plain = sodium_crypto_secretbox_open($cipher, $nonce, app_key());

    return $plain === false ? null : $plain;
}

function base64url_encode(string $data): string
{
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function base64url_decode(string $data): string|false
{
    $padded = strtr($data, '-_', '+/');
    $padded .= str_repeat('=', (4 - strlen($padded) % 4) % 4);

    return base64_decode($padded, true);
}

function random_token(int $bytes = 32): string
{
    return base64url_encode(random_bytes($bytes));
}
