<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

if (!is_post()) {
    json_response(['error' => 'Method not allowed'], 405);
}

csrf_check();

$input = json_decode((string) file_get_contents('php://input'), true);
$input = is_array($input) ? $input : [];
$action = (string) ($input['action'] ?? '');

try {
    switch ($action) {
        case 'login_options':
        case 'login_verify':
            if (!passkey_login_allowed()) {
                json_response(['error' => t('passkey_login_off')], 403);
            }

            if ($action === 'login_options') {
                json_response(webauthn_login_options());
            }

            if (login_throttled('passkey:' . client_ip())) {
                json_response(['error' => t('too_many_attempts')], 429);
            }

            try {
                $user = webauthn_login((array) ($input['credential'] ?? []));
            } catch (Throwable $e) {
                record_failed_login('passkey:' . client_ip());
                audit('login_failed', 'passkey: ' . $e->getMessage(), null, 'anonymous');
                json_response(['error' => t('passkey_failed')], 400);
            }

            // With local sign-in turned off, passkeys only work for administrators (break-glass).
            if ($user['auth_source'] !== 'local' || (!setting_bool('local_login_enabled') && $user['role'] !== 'admin')) {
                json_response(['error' => t('account_disabled')], 403);
            }

            if (account_block_reason($user) !== null) {
                json_response(['error' => account_block_reason($user)], 403);
            }

            login_user($user, 'passkey');
            json_response(['ok' => true, 'redirect' => url('index.php')]);

        case 'register_options':
            $user = require_login();

            if ($user['auth_source'] !== 'local') {
                json_response(['error' => 'Only local accounts can use passkeys.'], 403);
            }

            json_response(webauthn_registration_options($user));

        case 'register_verify':
            $user = require_login();

            if ($user['auth_source'] !== 'local') {
                json_response(['error' => 'Only local accounts can use passkeys.'], 403);
            }

            $name = mb_substr(trim((string) ($input['name'] ?? '')), 0, 100);
            webauthn_register($user, (array) ($input['credential'] ?? []), $name !== '' ? $name : 'Passkey');
            // With passkey sign-in off, a passkey doesn't replace the authenticator app.
            if (($_SESSION['mfa_setup_required'] ?? false) !== 'totp') {
                $_SESSION['mfa_setup_required'] = false;
            }
            audit('passkey_added', $name, (int) $user['id']);
            json_response(['ok' => true]);

        default:
            json_response(['error' => 'Unknown action'], 400);
    }
} catch (Throwable $e) {
    error_log('wgportal webauthn: ' . $e->getMessage());
    json_response(['error' => t('passkey_failed')], 400);
}
