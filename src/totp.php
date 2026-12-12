<?php
declare(strict_types=1);

const TOTP_PERIOD = 30;
const TOTP_DIGITS = 6;

function base32_encode(string $data): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    $output = '';

    foreach (str_split($data) as $char) {
        $bits .= str_pad(decbin(ord($char)), 8, '0', STR_PAD_LEFT);
    }

    foreach (str_split($bits, 5) as $chunk) {
        $output .= $alphabet[bindec(str_pad($chunk, 5, '0'))];
    }

    return $output;
}

function base32_decode(string $data): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $data = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $data) ?? '');
    $bits = '';
    $output = '';

    foreach (str_split($data) as $char) {
        $bits .= str_pad(decbin((int) strpos($alphabet, $char)), 5, '0', STR_PAD_LEFT);
    }

    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) {
            $output .= chr(bindec($byte));
        }
    }

    return $output;
}

function totp_generate_secret(): string
{
    return base32_encode(random_bytes(20));
}

function totp_code(string $secret, int $step): string
{
    $key = base32_decode($secret);
    $counter = pack('J', $step);
    $hash = hash_hmac('sha1', $counter, $key, true);
    $offset = ord($hash[19]) & 0x0f;

    $value = ((ord($hash[$offset]) & 0x7f) << 24)
        | (ord($hash[$offset + 1]) << 16)
        | (ord($hash[$offset + 2]) << 8)
        | ord($hash[$offset + 3]);

    return str_pad((string) ($value % (10 ** TOTP_DIGITS)), TOTP_DIGITS, '0', STR_PAD_LEFT);
}

/**
 * Verifies a code within ±1 step. Returns the matched step or null.
 * Steps at or below $lastStep are rejected to prevent code reuse.
 */
function totp_verify(string $secret, string $code, ?int $lastStep = null): ?int
{
    $code = preg_replace('/\s+/', '', $code) ?? '';

    if (!preg_match('/^\d{6}$/', $code)) {
        return null;
    }

    $current = intdiv(time(), TOTP_PERIOD);

    for ($offset = -1; $offset <= 1; $offset++) {
        $step = $current + $offset;

        if ($lastStep !== null && $step <= $lastStep) {
            continue;
        }

        if (hash_equals(totp_code($secret, $step), $code)) {
            return $step;
        }
    }

    return null;
}

function totp_uri(string $secret, string $account): string
{
    $issuer = setting('app_name', 'WG Portal');

    return 'otpauth://totp/' . rawurlencode($issuer . ':' . $account)
        . '?secret=' . $secret
        . '&issuer=' . rawurlencode($issuer)
        . '&period=' . TOTP_PERIOD
        . '&digits=' . TOTP_DIGITS;
}
