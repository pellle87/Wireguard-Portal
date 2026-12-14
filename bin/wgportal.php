<?php
declare(strict_types=1);

/*
 * Command-line tool for the server administrator.
 *
 *   php bin/wgportal.php password-login on|off
 *   php bin/wgportal.php passkey-login on|off
 *   php bin/wgportal.php recovery-code <username>
 *   php bin/wgportal.php migrate
 *
 * In Docker: docker compose exec wgportal php /var/www/wgportal/bin/wgportal.php …
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require dirname(__DIR__) . '/src/bootstrap.php';

$command = $argv[1] ?? '';
$argument = $argv[2] ?? '';

switch ($command) {
    case 'password-login':
        if ($argument === 'on') {
            setting_set('password_login_disabled', '0');
            audit('settings_saved', 'cli: password sign-in turned on', null, 'cli');
            echo "Password sign-in is on.\n";
            exit(0);
        }

        if ($argument === 'off') {
            if (admin_fallback_count() === 0) {
                fwrite(STDERR, "No active administrator can sign in with a passkey or SSO.\n");
                exit(1);
            }

            setting_set('password_login_disabled', '1');
            audit('settings_saved', 'cli: password sign-in turned off', null, 'cli');
            echo "Password sign-in is off.\n";
            exit(0);
        }

        break;

    case 'passkey-login':
        if ($argument === 'on') {
            setting_set('passkey_login_disabled', '0');
            audit('settings_saved', 'cli: passkey sign-in turned on', null, 'cli');
            echo "Passkey sign-in is on.\n";
            exit(0);
        }

        if ($argument === 'off') {
            if (sso_admin_count() === 0) {
                fwrite(STDERR, "No active administrator signs in through SSO (OpenID Connect or Microsoft 365).\n");
                exit(1);
            }

            setting_set('passkey_login_disabled', '1');
            audit('settings_saved', 'cli: passkey sign-in turned off', null, 'cli');
            echo "Passkey sign-in is off.\n";
            exit(0);
        }

        break;

    case 'recovery-code':
        $user = db_one("SELECT * FROM users WHERE auth_source = 'local' AND username = ?", [$argument]);

        if ($user === null) {
            fwrite(STDERR, "No local user named '" . $argument . "'.\n");
            exit(1);
        }

        $code = recovery_issue_temporary((int) $user['id']);
        audit('recovery_code_issued', $user['username'] . ' (cli)', (int) $user['id'], 'cli');
        echo "One-time code for " . $user['username'] . " (valid " . RECOVERY_ADMIN_HOURS . " hours): " . $code . "\n";
        echo "Sign in at " . url('login_recovery.php') . ($user['role'] === 'admin' ? '?local=1' : '') . "\n";
        exit(0);

    case 'migrate':
        db_migrate();
        echo "Database is up to date.\n";
        exit(0);
}

fwrite(STDERR, "Usage:\n"
    . "  php bin/wgportal.php password-login on|off\n"
    . "  php bin/wgportal.php passkey-login on|off\n"
    . "  php bin/wgportal.php recovery-code <username>\n"
    . "  php bin/wgportal.php migrate\n");
exit(2);
