<?php
declare(strict_types=1);

define('APP_ROOT', dirname(__DIR__));
define('APP_VERSION', trim((string) @file_get_contents(APP_ROOT . '/VERSION')) ?: 'dev');

require_once __DIR__ . '/core.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/crypto.php';
require_once __DIR__ . '/settings.php';
require_once __DIR__ . '/http.php';
require_once __DIR__ . '/i18n.php';
require_once __DIR__ . '/csrf.php';
require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/totp.php';
require_once __DIR__ . '/webauthn.php';
require_once __DIR__ . '/qr.php';
require_once __DIR__ . '/wireguard.php';
require_once __DIR__ . '/profiles.php';
require_once __DIR__ . '/networks.php';
require_once __DIR__ . '/update.php';
require_once __DIR__ . '/backup.php';
require_once __DIR__ . '/entra.php';
require_once __DIR__ . '/oidc.php';
require_once __DIR__ . '/recovery.php';
require_once __DIR__ . '/expiry.php';
require_once __DIR__ . '/jobs.php';
require_once __DIR__ . '/theme.php';
require_once __DIR__ . '/view.php';

// Never show PHP errors to visitors; they go to the web server log.
if (getenv('WGPORTAL_DEBUG') !== '1') {
    ini_set('display_errors', '0');
    ini_set('log_errors', '1');
}

if (PHP_SAPI !== 'cli') {
    send_security_headers();

    // Machine endpoints (the agent API) do not use cookies or sessions.
    if (!defined('WGPORTAL_NO_SESSION')) {
        start_session();
    }
}

// An update or restore is replacing files right now.
if (PHP_SAPI !== 'cli' && maintenance_active()) {
    http_response_code(503);
    header('Retry-After: 30');
    header('Content-Type: text/plain; charset=utf-8');
    exit("WG Portal is being updated. Try again in a minute.\n");
}

try {
    db_migrate();
} catch (Throwable $e) {
    // Log the details for the administrator, show visitors a plain error.
    error_log('wgportal: database migration failed: ' . $e->getMessage());

    if (PHP_SAPI === 'cli') {
        throw $e;
    }

    http_response_code(503);
    header('Content-Type: text/plain; charset=utf-8');
    exit("WG Portal: the database could not be updated. See the web server error log.\n");
}
