<?php
declare(strict_types=1);

/**
 * Returns the application configuration, from config.php or environment variables.
 */
function config(): array
{
    static $config = null;

    if ($config !== null) {
        return $config;
    }

    $file = APP_ROOT . '/config.php';

    if (is_file($file)) {
        $config = require $file;
    } else {
        $proxies = trim((string) getenv('WGPORTAL_TRUSTED_PROXIES'));

        $config = [
            'db' => [
                'host' => getenv('WGPORTAL_DB_HOST') ?: '127.0.0.1',
                'port' => (int) (getenv('WGPORTAL_DB_PORT') ?: 3306),
                'name' => getenv('WGPORTAL_DB_NAME') ?: 'wgportal',
                'user' => getenv('WGPORTAL_DB_USER') ?: 'wgportal',
                'pass' => getenv('WGPORTAL_DB_PASS') ?: '',
            ],
            'app_key' => getenv('WGPORTAL_APP_KEY') ?: '',
            'base_url' => getenv('WGPORTAL_BASE_URL') ?: '',
            'local_agent_token' => getenv('WGPORTAL_LOCAL_AGENT_TOKEN') ?: '',
            'trusted_proxies' => $proxies === '' ? [] : array_map('trim', explode(',', $proxies)),
        ];
    }

    $config['base_url'] = rtrim((string) ($config['base_url'] ?? ''), '/');

    if ($config['base_url'] === '') {
        throw new RuntimeException('base_url is not configured.');
    }

    return $config;
}

/**
 * Builds an absolute URL to a path below public/.
 */
function url(string $path = ''): string
{
    return config()['base_url'] . '/' . ltrim($path, '/');
}

/**
 * Path part of base_url, used for cookies (supports sub-folder installs).
 */
function base_path(): string
{
    $path = parse_url(config()['base_url'], PHP_URL_PATH);

    return ($path === null || $path === '') ? '/' : rtrim($path, '/') . '/';
}

function is_https(): bool
{
    return str_starts_with(config()['base_url'], 'https://');
}

/**
 * Client IP, honouring X-Forwarded-For only from trusted proxies.
 */
function client_ip(): string
{
    $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    $cached = $remote;

    if (!ip_is_trusted_proxy($remote)) {
        return $cached;
    }

    // Walk X-Forwarded-For from the right (closest hop) and skip our own
    // proxies; the first address that is not a trusted proxy is the client.
    $forwarded = (string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '');

    if ($forwarded !== '') {
        $hops = array_reverse(array_map('trim', explode(',', $forwarded)));

        foreach ($hops as $hop) {
            if (!filter_var($hop, FILTER_VALIDATE_IP)) {
                break;
            }

            $cached = $hop;

            if (!ip_is_trusted_proxy($hop)) {
                break;
            }
        }

        return $cached;
    }

    $realIp = trim((string) ($_SERVER['HTTP_X_REAL_IP'] ?? ''));

    if (filter_var($realIp, FILTER_VALIDATE_IP)) {
        $cached = $realIp;
    }

    return $cached;
}

/**
 * Trusted reverse proxies from config/environment and from the admin settings.
 * Entries are IP addresses or CIDR ranges (IPv4 or IPv6).
 */
function trusted_proxies(): array
{
    $entries = config()['trusted_proxies'] ?? [];

    try {
        $fromSettings = setting('trusted_proxies');
    } catch (Throwable $e) {
        $fromSettings = '';
    }

    $entries = array_merge($entries, preg_split('/[\s,]+/', $fromSettings, -1, PREG_SPLIT_NO_EMPTY) ?: []);

    return array_values(array_unique(array_filter(array_map('trim', $entries))));
}

function ip_is_trusted_proxy(string $ip): bool
{
    foreach (trusted_proxies() as $entry) {
        if (ip_matches($ip, $entry)) {
            return true;
        }
    }

    return false;
}

/**
 * True if $ip equals $entry or lies inside the CIDR range $entry.
 */
function ip_matches(string $ip, string $entry): bool
{
    $address = @inet_pton($ip);

    if ($address === false) {
        return false;
    }

    if (!str_contains($entry, '/')) {
        $single = @inet_pton($entry);

        return $single !== false && $single === $address;
    }

    [$network, $prefix] = explode('/', $entry, 2);
    $networkBinary = @inet_pton($network);

    if ($networkBinary === false || strlen($networkBinary) !== strlen($address) || !ctype_digit($prefix)) {
        return false;
    }

    $prefix = (int) $prefix;

    if ($prefix > strlen($address) * 8) {
        return false;
    }

    $fullBytes = intdiv($prefix, 8);
    $remainingBits = $prefix % 8;

    if (substr($address, 0, $fullBytes) !== substr($networkBinary, 0, $fullBytes)) {
        return false;
    }

    if ($remainingBits === 0) {
        return true;
    }

    $mask = (0xFF << (8 - $remainingBits)) & 0xFF;

    return (ord($address[$fullBytes]) & $mask) === (ord($networkBinary[$fullBytes]) & $mask);
}

/**
 * Validates a list of IPs/CIDRs for the trusted proxy setting.
 */
function normalize_proxy_list(string $input): ?string
{
    $entries = preg_split('/[\s,]+/', trim($input), -1, PREG_SPLIT_NO_EMPTY) ?: [];

    foreach ($entries as $entry) {
        $ip = str_contains($entry, '/') ? explode('/', $entry, 2)[0] : $entry;

        if (!filter_var($ip, FILTER_VALIDATE_IP) || !ip_matches($ip, $entry)) {
            return null;
        }
    }

    return implode(', ', $entries);
}

function send_security_headers(): void
{
    header_remove('X-Powered-By');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('X-Robots-Tag: noindex, nofollow, noarchive, nosnippet, noimageindex');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cross-Origin-Resource-Policy: same-origin');
    header('X-Permitted-Cross-Domain-Policies: none');
    header(
        "Content-Security-Policy: default-src 'self'; img-src 'self' data:; script-src 'self'; "
        . "style-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://login.microsoftonline.com"
    );

    if (is_https()) {
        header('Strict-Transport-Security: max-age=31536000');
    }
}

function start_session(): void
{
    // A neutral cookie name that does not reveal what the site is.
    session_name('sid');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => base_path(),
        'secure' => is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    ini_set('session.use_strict_mode', '1');
    session_start();

    $idleLimit = 60 * 60 * 8;
    $absoluteLimit = 60 * 60 * 12;
    $now = time();
    $idle = isset($_SESSION['last_activity']) && ($now - (int) $_SESSION['last_activity']) > $idleLimit;
    $tooOld = isset($_SESSION['login_at']) && ($now - (int) $_SESSION['login_at']) > $absoluteLimit;

    if ($idle || $tooOld) {
        $_SESSION = [];
        session_regenerate_id(true);
    }

    $_SESSION['last_activity'] = $now;
}
