<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

$admin = require_admin();

if (is_post()) {
    csrf_check();
    $section = post_str('section', 20);
    $errors = [];

    if ($section === 'general') {
        setting_set('app_name', post_str('app_name', 100) ?: 'WG Portal');
        setting_set('default_lang', in_array(post_str('default_lang'), SUPPORTED_LANGS, true) ? post_str('default_lang') : 'sv');
        setting_set('local_login_enabled', isset($_POST['local_login_enabled']) ? '1' : '0');
        setting_set('local_require_mfa', isset($_POST['local_require_mfa']) ? '1' : '0');

        // Passkeys first: whether passwords can be turned off depends on it.
        $disablePasskeys = isset($_POST['passkey_login_disabled']);

        if ($disablePasskeys && sso_admin_count() === 0) {
            $errors[] = t('passkey_off_needs_sso');
        } else {
            setting_set('passkey_login_disabled', $disablePasskeys ? '1' : '0');
        }

        $disablePasswords = isset($_POST['password_login_disabled']);
        $previous = setting('password_login_disabled');
        setting_set('password_login_disabled', $disablePasswords ? '1' : '0');

        if ($disablePasswords && admin_fallback_count() === 0) {
            setting_set('password_login_disabled', $previous);
            $errors[] = t('password_off_needs_passkey');
        }
    }

    if ($section === 'wireguard') {
        $host = post_str('wg_endpoint_host', 255);
        $port = post_int('wg_listen_port');
        $mtu = post_str('wg_mtu', 5);
        $manualKey = post_str('wg_server_pubkey_manual', 44);

        $validHost = filter_var($host, FILTER_VALIDATE_IP)
            || preg_match('/^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/', $host);

        if ($host !== '' && !$validHost) {
            $errors[] = t('invalid_host');
        }

        if ($port < 1 || $port > 65535) {
            $errors[] = t('invalid_port');
        }

        if ($mtu !== '' && (!ctype_digit($mtu) || (int) $mtu < 1280 || (int) $mtu > 1500)) {
            $errors[] = t('invalid_mtu');
        }

        if ($manualKey !== '' && !wg_valid_key($manualKey)) {
            $errors[] = t('invalid_key');
        }

        if ($errors === []) {
            setting_set('wg_endpoint_host', $host);
            setting_set('wg_listen_port', (string) $port);
            setting_set('wg_mtu', $mtu);
            setting_set('wg_server_pubkey_manual', $manualKey);
            wg_bump_config_version();
        }
    }

    if ($section === 'entra') {
        $tenant = strtolower(post_str('entra_tenant_id', 36));
        $client = strtolower(post_str('entra_client_id', 36));
        $access = strtolower(post_str('entra_access_group_id', 36));
        $adminGroup = strtolower(post_str('entra_admin_group_id', 36));
        $secret = (string) ($_POST['entra_client_secret'] ?? '');

        foreach ([$tenant, $client, $access] as $guid) {
            if ($guid !== '' && !is_guid($guid)) {
                $errors[] = t('invalid_guid');
                break;
            }
        }

        if ($adminGroup !== '' && !is_guid($adminGroup)) {
            $errors[] = t('invalid_guid');
        }

        if ($errors === []) {
            setting_set('entra_enabled', isset($_POST['entra_enabled']) ? '1' : '0');
            setting_set('entra_tenant_id', $tenant);
            setting_set('entra_client_id', $client);
            setting_set('entra_access_group_id', $access);
            setting_set('entra_admin_group_id', $adminGroup);
            setting_set('entra_sync_minutes', (string) max(1, min(1440, post_int('entra_sync_minutes'))));
            setting_set('entra_button_label', post_str('entra_button_label', 100) ?: 'Microsoft 365');

            if ($secret !== '') {
                setting_set('entra_client_secret', $secret, true);
            }
        }
    }

    if ($section === 'oidc') {
        $issuer = rtrim(post_str('oidc_issuer', 255), '/');
        $claimPattern = '/^[A-Za-z0-9_:.\/-]{1,100}$/';
        $groupsClaim = post_str('oidc_groups_claim', 100) ?: 'groups';
        $usernameClaim = post_str('oidc_username_claim', 100) ?: 'preferred_username';
        $secret = (string) ($_POST['oidc_client_secret'] ?? '');

        if ($issuer !== '' && (!filter_var($issuer, FILTER_VALIDATE_URL) || !str_starts_with($issuer, 'https://'))) {
            $errors[] = t('invalid_issuer');
        }

        if (!preg_match($claimPattern, $groupsClaim) || !preg_match($claimPattern, $usernameClaim)) {
            $errors[] = t('invalid_claim');
        }

        if ($errors === []) {
            setting_set('oidc_enabled', isset($_POST['oidc_enabled']) ? '1' : '0');
            setting_set('oidc_button_label', post_str('oidc_button_label', 100) ?: 'SSO');
            setting_set('oidc_issuer', $issuer);
            setting_set('oidc_client_id', post_str('oidc_client_id', 255));
            setting_set('oidc_scopes', post_str('oidc_scopes', 255) ?: 'openid profile email groups');
            setting_set('oidc_groups_claim', $groupsClaim);
            setting_set('oidc_username_claim', $usernameClaim);
            setting_set('oidc_access_group', post_str('oidc_access_group', 191));
            setting_set('oidc_admin_group', post_str('oidc_admin_group', 191));
            setting_set('oidc_check_minutes', (string) max(5, min(1440, post_int('oidc_check_minutes'))));
            setting_set('oidc_max_inactive_days', (string) max(0, min(3650, post_int('oidc_max_inactive_days'))));

            if ($secret !== '') {
                setting_set('oidc_client_secret', $secret, true);
            }

            if (isset($_POST['oidc_clear_secret'])) {
                setting_set('oidc_client_secret', '');
            }

            // New issuer: fetch discovery and keys again.
            setting_set('oidc_discovery_cache', '');
            setting_set('oidc_jwks_cache', '');
        }
    }

    if ($section === 'oidc_test') {
        try {
            $discovery = oidc_discovery(true);
            $keys = oidc_jwks(true);
            flash('success', t('oidc_test_ok', [
                'issuer' => $discovery['issuer'],
                'keys' => count($keys),
                'algs' => implode(', ', $discovery['id_token_signing_alg_values_supported']),
            ]));
        } catch (Throwable $e) {
            flash('error', t('oidc_test_failed') . ': ' . $e->getMessage());
        }

        redirect('admin/settings.php#oidc');
    }

    if ($section === 'entra_test') {
        try {
            $members = entra_group_users(setting('entra_access_group_id'));
            flash('success', t('entra_test_ok', ['n' => count($members)]));
        } catch (Throwable $e) {
            flash('error', t('entra_test_failed') . ': ' . $e->getMessage());
        }

        redirect('admin/settings.php#entra');
    }

    if ($section === 'security') {
        $perAccount = post_int('attempts_account');
        $perIp = post_int('attempts_ip');
        $minutes = post_int('attempts_window');
        $proxies = normalize_proxy_list(post_str('proxy_list', 2000));

        if ($perAccount < 1 || $perAccount > 100 || $perIp < 1 || $perIp > 1000 || $minutes < 1 || $minutes > 1440) {
            $errors[] = t('invalid_login_limits');
        }

        if ($proxies === null) {
            $errors[] = t('invalid_proxies');
        }

        if ($errors === []) {
            setting_set('login_max_per_account', (string) $perAccount);
            setting_set('login_max_per_ip', (string) $perIp);
            setting_set('login_window_minutes', (string) $minutes);
            setting_set('trusted_proxies', (string) $proxies);
        }
    }

    if ($section === 'unblock') {
        $type = post_str('type', 10) === 'ip' ? 'ip' : 'account';
        $value = post_str('value', 255);
        login_unblock($type, $value);
        audit('login_unblocked', $type . ' ' . $value);
        flash('success', t('unblocked', ['value' => $value]));
        redirect('admin/settings.php#security');
    }

    if ($section === 'agent_token') {
        $token = random_token(32);
        setting_set('agent_token_hash', hash('sha256', $token));
        $_SESSION['new_agent_token'] = $token;
        audit('agent_token_generated', '');
        redirect('admin/settings.php#agent');
    }

    if ($errors !== []) {
        flash('error', implode(' ', array_unique($errors)));
    } else {
        audit('settings_saved', $section);
        flash('success', t('saved'));
    }

    redirect('admin/settings.php#' . $section);
}

$newToken = $_SESSION['new_agent_token'] ?? null;
unset($_SESSION['new_agent_token']);

render_header(t('nav_settings'));
?>
<h1><?= e(t('nav_settings')) ?></h1>

<section class="card" id="general">
    <h2><?= e(t('settings_general')) ?></h2>
    <form method="post" class="form grid-form">
        <?= csrf_field() ?>
        <input type="hidden" name="section" value="general">
        <label><?= e(t('app_name')) ?><input type="text" name="app_name" maxlength="100" value="<?= e(setting('app_name')) ?>"></label>
        <label><?= e(t('default_language')) ?>
            <select name="default_lang">
                <option value="sv" <?= setting('default_lang') === 'sv' ? 'selected' : '' ?>>Svenska</option>
                <option value="en" <?= setting('default_lang') === 'en' ? 'selected' : '' ?>>English</option>
            </select>
        </label>
        <label class="check"><input type="checkbox" name="local_login_enabled" value="1" <?= setting_bool('local_login_enabled') ? 'checked' : '' ?>> <?= e(t('local_login_enabled')) ?></label>
        <label class="check"><input type="checkbox" name="local_require_mfa" value="1" <?= setting_bool('local_require_mfa') ? 'checked' : '' ?>> <?= e(t('local_require_mfa')) ?></label>
        <p class="hint full"><?= e(t('local_login_hint')) ?></p>
        <?php
        $passkeyAdmins = passkey_admin_count();
        $ssoAdmins = sso_admin_count();
        $passwordPossible = $ssoAdmins > 0 || $passkeyAdmins > 0;
        ?>
        <label class="check full">
            <input type="checkbox" name="password_login_disabled" value="1"
                <?= setting_bool('password_login_disabled') ? 'checked' : '' ?>
                <?= !$passwordPossible && !setting_bool('password_login_disabled') ? 'disabled' : '' ?>>
            <?= e(t('password_login_disabled')) ?>
        </label>
        <p class="hint full">
            <?= e(t('password_login_disabled_hint', ['n' => $passkeyAdmins, 'sso' => $ssoAdmins])) ?>
        </p>
        <?php if (setting_bool('password_login_disabled') && password_login_allowed()): ?>
            <div class="alert alert-warning full"><?= e(t('password_off_inactive')) ?></div>
        <?php endif; ?>
        <label class="check full">
            <input type="checkbox" name="passkey_login_disabled" value="1"
                <?= setting_bool('passkey_login_disabled') ? 'checked' : '' ?>
                <?= $ssoAdmins === 0 && !setting_bool('passkey_login_disabled') ? 'disabled' : '' ?>>
            <?= e(t('passkey_login_disabled')) ?>
        </label>
        <p class="hint full">
            <?= e(t('passkey_login_disabled_hint', ['sso' => $ssoAdmins])) ?>
        </p>
        <?php if (setting_bool('passkey_login_disabled') && passkey_login_allowed()): ?>
            <div class="alert alert-warning full"><?= e(t('passkey_off_inactive')) ?></div>
        <?php endif; ?>
        <div class="full"><button type="submit" class="btn btn-primary"><?= e(t('save')) ?></button></div>
    </form>
</section>

<?php
$blocks = login_blocks();
$envProxies = config()['trusted_proxies'] ?? [];
?>
<section class="card" id="security">
    <h2><?= e(t('settings_security')) ?></h2>
    <form method="post" class="form grid-form" autocomplete="off">
        <?= csrf_field() ?>
        <input type="hidden" name="section" value="security">
        <label><?= e(t('login_max_per_account')) ?>
            <input type="number" name="attempts_account" min="1" max="100" autocomplete="off" data-bwignore data-1p-ignore data-lpignore="true"
                   value="<?= e(setting('login_max_per_account')) ?>">
        </label>
        <label><?= e(t('login_max_per_ip')) ?>
            <input type="number" name="attempts_ip" min="1" max="1000" autocomplete="off" data-bwignore data-1p-ignore data-lpignore="true"
                   value="<?= e(setting('login_max_per_ip')) ?>">
        </label>
        <label><?= e(t('login_window_minutes')) ?>
            <input type="number" name="attempts_window" min="1" max="1440" autocomplete="off" data-bwignore data-1p-ignore data-lpignore="true"
                   value="<?= e(setting('login_window_minutes')) ?>">
        </label>
        <p class="hint full"><?= e(t('login_limits_hint')) ?></p>
        <label class="full"><?= e(t('trusted_proxies')) ?>
            <input type="text" name="proxy_list" autocomplete="off" data-bwignore data-1p-ignore data-lpignore="true"
                   value="<?= e(setting('trusted_proxies')) ?>" placeholder="10.10.100.10, 172.18.0.0/16">
            <span class="hint"><?= e(t('trusted_proxies_hint')) ?></span>
            <?php if ($envProxies !== []): ?>
                <span class="hint"><?= e(t('trusted_proxies_env', ['list' => implode(', ', $envProxies)])) ?></span>
            <?php endif; ?>
        </label>
        <div class="full"><button type="submit" class="btn btn-primary"><?= e(t('save')) ?></button></div>
    </form>

    <dl class="kv">
        <dt><?= e(t('your_ip')) ?></dt><dd class="mono"><?= e(client_ip()) ?></dd>
        <dt>REMOTE_ADDR</dt><dd class="mono"><?= e((string) ($_SERVER['REMOTE_ADDR'] ?? '–')) ?></dd>
        <dt>X-Forwarded-For</dt><dd class="mono"><?= e((string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '–')) ?></dd>
    </dl>
    <?php if (!empty($_SERVER['HTTP_X_FORWARDED_FOR']) && client_ip() === ($_SERVER['REMOTE_ADDR'] ?? '')): ?>
        <div class="alert alert-warning"><?= e(t('proxy_not_trusted', ['ip' => (string) $_SERVER['REMOTE_ADDR']])) ?></div>
    <?php endif; ?>

    <h3><?= e(t('current_blocks')) ?></h3>
    <?php if ($blocks === []): ?>
        <p class="muted small"><?= e(t('no_blocks')) ?></p>
    <?php else: ?>
        <table class="table">
            <thead>
            <tr>
                <th><?= e(t('blocked')) ?></th>
                <th><?= e(t('failed_attempts')) ?></th>
                <th><?= e(t('blocked_until')) ?></th>
                <th></th>
            </tr>
            </thead>
            <tbody>
            <?php foreach ($blocks as $block): ?>
                <tr>
                    <td>
                        <span class="badge"><?= e($block['type'] === 'ip' ? 'IP' : t('account')) ?></span>
                        <span class="mono"><?= e($block['value']) ?></span>
                    </td>
                    <td><?= (int) $block['attempts'] ?></td>
                    <td><?= e(t('approx_time', ['time' => format_datetime($block['until'])])) ?></td>
                    <td class="right">
                        <form method="post">
                            <?= csrf_field() ?>
                            <input type="hidden" name="section" value="unblock">
                            <input type="hidden" name="type" value="<?= e($block['type']) ?>">
                            <input type="hidden" name="value" value="<?= e($block['value']) ?>">
                            <button type="submit" class="btn btn-small"><?= e(t('unblock')) ?></button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    <?php endif; ?>
</section>

<section class="card" id="wireguard">
    <h2>WireGuard</h2>
    <form method="post" class="form grid-form">
        <?= csrf_field() ?>
        <input type="hidden" name="section" value="wireguard">
        <label><?= e(t('endpoint_host')) ?>
            <input type="text" name="wg_endpoint_host" maxlength="255" placeholder="vpn.example.com" value="<?= e(setting('wg_endpoint_host')) ?>">
            <span class="hint"><?= e(t('endpoint_host_hint')) ?></span>
        </label>
        <label><?= e(t('listen_port')) ?><input type="number" name="wg_listen_port" min="1" max="65535" value="<?= e(setting('wg_listen_port')) ?>"></label>
        <label><?= e(t('mtu')) ?><input type="text" name="wg_mtu" placeholder="1420" value="<?= e(setting('wg_mtu')) ?>"></label>
        <label><?= e(t('server_pubkey_manual')) ?>
            <input type="text" name="wg_server_pubkey_manual" maxlength="44" value="<?= e(setting('wg_server_pubkey_manual')) ?>">
            <span class="hint"><?= e(t('server_pubkey_hint')) ?> <?= e(setting('wg_server_pubkey') ?: '–') ?></span>
        </label>
        <div class="full"><button type="submit" class="btn btn-primary"><?= e(t('save')) ?></button></div>
    </form>
</section>

<section class="card" id="agent">
    <h2><?= e(t('agent')) ?></h2>
    <p class="muted"><?= e(t('agent_intro')) ?></p>
    <?php if ($newToken !== null): ?>
        <div class="alert alert-success">
            <?= e(t('agent_token_once')) ?>
            <pre class="config" id="agent-token"><?= e($newToken) ?></pre>
            <button type="button" class="btn btn-small" data-copy="#agent-token" data-copied="<?= e(t('copied')) ?>"><?= e(t('copy')) ?></button>
        </div>
    <?php endif; ?>
    <dl class="kv">
        <dt><?= e(t('portal_url_for_agent')) ?></dt><dd class="mono"><?= e(config()['base_url']) ?></dd>
        <dt><?= e(t('token')) ?></dt><dd><?= e(setting('agent_token_hash') !== '' ? t('token_set') : t('token_not_set')) ?></dd>
        <dt><?= e(t('local_agent')) ?></dt><dd><?= e(!empty(config()['local_agent_token']) ? t('local_agent_on') : t('local_agent_off')) ?></dd>
    </dl>
    <form method="post" data-confirm="<?= e(t('confirm_new_token')) ?>">
        <?= csrf_field() ?>
        <input type="hidden" name="section" value="agent_token">
        <button type="submit" class="btn"><?= e(t('generate_token')) ?></button>
    </form>
</section>

<section class="card" id="oidc">
    <h2>OpenID Connect (Pocket ID, Authentik, Keycloak …)</h2>
    <p class="muted"><?= e(t('oidc_intro')) ?></p>
    <dl class="kv">
        <dt><?= e(t('redirect_uri')) ?></dt><dd class="mono small"><?= e(oidc_redirect_uri()) ?></dd>
    </dl>
    <form method="post" class="form grid-form" autocomplete="off">
        <?= csrf_field() ?>
        <input type="hidden" name="section" value="oidc">
        <label class="check full"><input type="checkbox" name="oidc_enabled" value="1" <?= setting_bool('oidc_enabled') ? 'checked' : '' ?>> <?= e(t('oidc_enabled')) ?></label>
        <label><?= e(t('button_label')) ?><input type="text" name="oidc_button_label" maxlength="100" value="<?= e(setting('oidc_button_label')) ?>"></label>
        <label><?= e(t('oidc_issuer')) ?>
            <input type="text" inputmode="url" name="oidc_issuer" maxlength="255" placeholder="https://id.example.com" value="<?= e(setting('oidc_issuer')) ?>">
            <span class="hint"><?= e(t('oidc_issuer_hint')) ?></span>
        </label>
        <label><?= e(t('oidc_client_id')) ?><input type="text" name="oidc_client_id" maxlength="255" value="<?= e(setting('oidc_client_id')) ?>"></label>
        <label><?= e(t('client_secret')) ?>
            <input type="password" name="oidc_client_secret" autocomplete="new-password" data-bwignore data-1p-ignore data-lpignore="true"
                   placeholder="<?= e(setting('oidc_client_secret') !== '' ? t('secret_keep') : t('oidc_public_client')) ?>">
            <?php if (setting('oidc_client_secret') !== ''): ?>
                <span class="check"><input type="checkbox" name="oidc_clear_secret" value="1"> <?= e(t('oidc_clear_secret')) ?></span>
            <?php endif; ?>
        </label>
        <label><?= e(t('oidc_scopes')) ?>
            <input type="text" name="oidc_scopes" maxlength="255" value="<?= e(setting('oidc_scopes')) ?>">
            <span class="hint"><?= e(t('oidc_scopes_hint')) ?></span>
        </label>
        <label><?= e(t('oidc_groups_claim')) ?><input type="text" name="oidc_groups_claim" maxlength="100" value="<?= e(setting('oidc_groups_claim')) ?>"></label>
        <label><?= e(t('oidc_username_claim')) ?><input type="text" name="oidc_username_claim" maxlength="100" value="<?= e(setting('oidc_username_claim')) ?>"></label>
        <label><?= e(t('oidc_access_group')) ?>
            <input type="text" name="oidc_access_group" maxlength="191" value="<?= e(setting('oidc_access_group')) ?>">
            <span class="hint"><?= e(t('oidc_access_group_hint')) ?></span>
        </label>
        <label><?= e(t('oidc_admin_group')) ?><input type="text" name="oidc_admin_group" maxlength="191" value="<?= e(setting('oidc_admin_group')) ?>"></label>
        <label><?= e(t('oidc_check_minutes')) ?>
            <input type="number" name="oidc_check_minutes" min="5" max="1440" value="<?= e(setting('oidc_check_minutes')) ?>">
            <span class="hint"><?= e(t('oidc_check_hint')) ?></span>
        </label>
        <label><?= e(t('oidc_max_inactive_days')) ?>
            <input type="number" name="oidc_max_inactive_days" min="0" max="3650" value="<?= e(setting('oidc_max_inactive_days')) ?>">
            <span class="hint"><?= e(t('oidc_max_inactive_hint')) ?></span>
        </label>
        <div class="full"><button type="submit" class="btn btn-primary"><?= e(t('save')) ?></button></div>
    </form>
    <?php if (oidc_issuer() !== ''): ?>
        <form method="post">
            <?= csrf_field() ?>
            <input type="hidden" name="section" value="oidc_test">
            <button type="submit" class="btn btn-ghost"><?= e(t('oidc_test')) ?></button>
        </form>
    <?php endif; ?>
</section>

<section class="card" id="entra">
    <h2>Microsoft 365 / Entra ID</h2>
    <p class="muted"><?= e(t('entra_intro')) ?></p>
    <dl class="kv">
        <dt><?= e(t('redirect_uri')) ?></dt><dd class="mono small"><?= e(entra_redirect_uri()) ?></dd>
        <dt><?= e(t('permissions')) ?></dt><dd class="mono small">User.Read.All, GroupMember.Read.All (Application)</dd>
    </dl>
    <form method="post" class="form grid-form">
        <?= csrf_field() ?>
        <input type="hidden" name="section" value="entra">
        <label class="check full"><input type="checkbox" name="entra_enabled" value="1" <?= setting_bool('entra_enabled') ? 'checked' : '' ?>> <?= e(t('entra_enabled')) ?></label>
        <label><?= e(t('tenant_id')) ?><input type="text" name="entra_tenant_id" maxlength="36" value="<?= e(setting('entra_tenant_id')) ?>"></label>
        <label><?= e(t('client_id')) ?><input type="text" name="entra_client_id" maxlength="36" value="<?= e(setting('entra_client_id')) ?>"></label>
        <label><?= e(t('client_secret')) ?>
            <input type="password" name="entra_client_secret" autocomplete="new-password" data-bwignore data-1p-ignore data-lpignore="true" placeholder="<?= e(setting('entra_client_secret') !== '' ? t('secret_keep') : '') ?>">
        </label>
        <label><?= e(t('access_group')) ?>
            <input type="text" name="entra_access_group_id" maxlength="36" value="<?= e(setting('entra_access_group_id')) ?>">
            <span class="hint"><?= e(t('access_group_hint')) ?></span>
        </label>
        <label><?= e(t('admin_group')) ?><input type="text" name="entra_admin_group_id" maxlength="36" value="<?= e(setting('entra_admin_group_id')) ?>"></label>
        <label><?= e(t('sync_minutes')) ?><input type="number" name="entra_sync_minutes" min="1" max="1440" value="<?= e(setting('entra_sync_minutes')) ?>"></label>
        <label><?= e(t('button_label')) ?><input type="text" name="entra_button_label" maxlength="100" value="<?= e(setting('entra_button_label')) ?>"></label>
        <div class="full"><button type="submit" class="btn btn-primary"><?= e(t('save')) ?></button></div>
    </form>
    <?php if (entra_enabled()): ?>
        <form method="post">
            <?= csrf_field() ?>
            <input type="hidden" name="section" value="entra_test">
            <button type="submit" class="btn btn-ghost"><?= e(t('entra_test')) ?></button>
        </form>
    <?php endif; ?>
</section>
<?php
render_footer();
