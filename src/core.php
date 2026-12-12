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
    $remote = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    $trusted = config()['trusted_proxies'] ?? [];

    if (in_array($remote, $trusted, true) && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $parts = array_map('trim', explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']));
        $candidate = end($parts);

        if (filter_var($candidate, FILTER_VALIDATE_IP)) {
            return $candidate;
        }
    }

    return $remote;
}

function send_security_headers(): void
{
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: same-origin');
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
    session_name('wgportal');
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
    $now = time();

    if (isset($_SESSION['last_activity']) && ($now - (int) $_SESSION['last_activity']) > $idleLimit) {
        $_SESSION = [];
        session_regenerate_id(true);
    }

    $_SESSION['last_activity'] = $now;
}
