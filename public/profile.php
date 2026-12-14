<?php
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';

$user = require_login();
$isLocal = $user['auth_source'] === 'local';
$passwordAllowed = password_login_allowed();
$hasPassword = $user['password_hash'] !== null;

if (is_post()) {
    csrf_check();
    $action = post_str('action', 50);

    if ($action === 'language') {
        $lang = post_str('lang', 5);
        $value = in_array($lang, SUPPORTED_LANGS, true) ? $lang : null;
        db_exec('UPDATE users SET lang = ? WHERE id = ?', [$value, $user['id']]);
        redirect('profile.php');
    }

    if ($action === 'theme') {
        save_theme(post_str('theme', 5));
        redirect('profile.php');
    }

    if ($isLocal && $action === 'password') {
        $current = (string) ($_POST['current_password'] ?? '');
        $new = (string) ($_POST['new_password'] ?? '');
        $confirm = (string) ($_POST['new_password_confirm'] ?? '');

        $reauth = 'reauth:' . $user['username'];

        if (login_throttled($reauth)) {
            flash('error', t('too_many_attempts'));
        } elseif ($hasPassword && verify_local_password($user['username'], $current) === null) {
            // An account without a password (signed in with a passkey) can set one directly.
            record_failed_login($reauth);
            flash('error', t('invalid_credentials'));
        } elseif (!password_is_strong_enough($new)) {
            flash('error', t('password_too_short'));
        } elseif (!hash_equals($new, $confirm)) {
            flash('error', t('password_mismatch'));
        } else {
            db_exec('UPDATE users SET password_hash = ? WHERE id = ?', [hash_password($new), $user['id']]);
            user_revoke_sessions((int) $user['id'], true);
            audit('password_changed', '', (int) $user['id']);
            flash('success', t('password_changed'));
        }

        redirect('profile.php');
    }

    if ($isLocal && $action === 'totp_start') {
        $_SESSION['totp_pending'] = totp_generate_secret();
        redirect('profile.php#totp');
    }

    if ($isLocal && $action === 'totp_confirm') {
        $secret = (string) ($_SESSION['totp_pending'] ?? '');
        $step = $secret !== '' ? totp_verify($secret, post_str('code', 10)) : null;

        if ($step === null) {
            flash('error', t('invalid_code'));
        } else {
            db_exec(
                'UPDATE users SET totp_secret_enc = ?, totp_enabled = 1, totp_last_step = ? WHERE id = ?',
                [encrypt_secret($secret), $step, $user['id']]
            );
            unset($_SESSION['totp_pending']);

            // Without password sign-in only a new passkey gets the user back in.
            if (($_SESSION['mfa_setup_required'] ?? false) !== 'passkey') {
                $_SESSION['mfa_setup_required'] = false;
            }

            audit('totp_enabled', '', (int) $user['id']);
            flash('success', t('totp_enabled_msg'));
        }

        redirect('profile.php#totp');
    }

    if ($isLocal && $action === 'totp_disable') {
        $reauth = 'reauth:' . $user['username'];

        if (login_throttled($reauth)) {
            flash('error', t('too_many_attempts'));
        } elseif (verify_local_password($user['username'], (string) ($_POST['current_password'] ?? '')) === null) {
            record_failed_login($reauth);
            flash('error', t('invalid_credentials'));
        } else {
            db_exec('UPDATE users SET totp_secret_enc = NULL, totp_enabled = 0, totp_last_step = NULL WHERE id = ?', [$user['id']]);
            user_revoke_sessions((int) $user['id'], true);
            audit('totp_disabled', '', (int) $user['id']);
            flash('success', t('totp_disabled_msg'));
        }

        redirect('profile.php#totp');
    }

    if ($isLocal && $action === 'recovery_generate') {
        $_SESSION['new_recovery_codes'] = recovery_generate((int) $user['id']);
        redirect('profile.php#recovery');
    }

    if ($isLocal && $action === 'passkey_delete') {
        $count = (int) db_value('SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?', [$user['id']]);

        if ($count === 1 && $user['role'] === 'admin' && would_lock_out_admins((int) $user['id'])) {
            flash('error', t('last_admin_passkey'));
            redirect('profile.php#passkeys');
        }

        $deleted = db_exec('DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?', [post_int('id'), $user['id']]);

        if ($deleted > 0) {
            audit('passkey_removed', 'id=' . post_int('id'), (int) $user['id']);
            flash('success', t('passkey_removed'));
        }

        redirect('profile.php#passkeys');
    }

    redirect('profile.php');
}

$passkeys = db_all('SELECT * FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at', [$user['id']]);
$totpPending = $_SESSION['totp_pending'] ?? null;
$newRecoveryCodes = $_SESSION['new_recovery_codes'] ?? null;
unset($_SESSION['new_recovery_codes']);
$recoveryRemaining = $isLocal ? recovery_remaining((int) $user['id']) : 0;
$totpQr = $totpPending !== null ? qr_data_uri(totp_uri($totpPending, $user['username'])) : null;

render_header(t('nav_profile'));
?>
<h1><?= e(t('nav_profile')) ?></h1>

<?php if (!empty($_SESSION['mfa_setup_required'])): ?>
    <div class="alert alert-warning">
        <?= e(t($_SESSION['mfa_setup_required'] === 'passkey' ? 'passkey_setup_required' : 'mfa_setup_required')) ?>
    </div>
<?php endif; ?>

<div class="grid-2">
    <section class="card">
        <h2><?= e(t('account')) ?></h2>
        <dl class="kv">
            <dt><?= e(t('username')) ?></dt><dd><?= e($user['username']) ?></dd>
            <dt><?= e(t('name')) ?></dt><dd><?= e($user['display_name']) ?></dd>
            <dt><?= e(t('account_type')) ?></dt><dd><?= e(auth_source_label($user['auth_source'])) ?></dd>
            <dt><?= e(t('profiles')) ?></dt><dd><?= e(implode(', ', array_column(user_profiles($user), 'name')) ?: '–') ?></dd>
        </dl>
        <form method="post" class="form-inline">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="language">
            <label><?= e(t('language')) ?>
                <select name="lang" data-autosubmit>
                    <option value=""><?= e(t('lang_default')) ?></option>
                    <option value="sv" <?= $user['lang'] === 'sv' ? 'selected' : '' ?>>Svenska</option>
                    <option value="en" <?= $user['lang'] === 'en' ? 'selected' : '' ?>>English</option>
                </select>
            </label>
        </form>
        <form method="post" class="form-inline">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="theme">
            <label><?= e(t('theme')) ?>
                <select name="theme" data-autosubmit>
                    <?php foreach (THEMES as $option): ?>
                        <option value="<?= e($option) ?>" <?= current_theme() === $option ? 'selected' : '' ?>><?= e(t('theme_' . $option)) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>
        </form>
    </section>

    <?php if ($isLocal && $passwordAllowed): ?>
        <section class="card">
            <h2><?= e(t('change_password')) ?></h2>
            <form method="post" class="form">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="password">
                <?php if ($hasPassword): ?>
                    <label><?= e(t('current_password')) ?>
                        <input type="password" name="current_password" required autocomplete="current-password">
                    </label>
                <?php endif; ?>
                <label><?= e(t('new_password')) ?>
                    <input type="password" name="new_password" required minlength="12" autocomplete="new-password">
                </label>
                <label><?= e(t('password_confirm')) ?>
                    <input type="password" name="new_password_confirm" required minlength="12" autocomplete="new-password">
                </label>
                <button type="submit" class="btn"><?= e(t('save')) ?></button>
            </form>
        </section>
    <?php endif; ?>
</div>

<?php if ($isLocal): ?>
    <div class="grid-2">
        <section class="card" id="totp">
            <h2><?= e(t('totp_title')) ?></h2>
            <?php if (!$passwordAllowed): ?>
                <p class="muted"><?= e(t('totp_unused_without_password')) ?></p>
            <?php elseif ((int) $user['totp_enabled'] === 1): ?>
                <p><span class="badge badge-ok"><?= e(t('enabled')) ?></span></p>
                <form method="post" class="form" data-confirm="<?= e(t('confirm_totp_disable')) ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="totp_disable">
                    <label><?= e(t('current_password')) ?>
                        <input type="password" name="current_password" required autocomplete="current-password">
                    </label>
                    <button type="submit" class="btn btn-danger"><?= e(t('disable')) ?></button>
                </form>
            <?php elseif ($totpPending !== null): ?>
                <p><?= e(t('totp_scan')) ?></p>
                <?php if ($totpQr !== null): ?>
                    <img class="qr qr-small" src="<?= e($totpQr) ?>" alt="QR">
                <?php endif; ?>
                <p class="mono small"><?= e(chunk_split($totpPending, 4, ' ')) ?></p>
                <form method="post" class="form-inline">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="totp_confirm">
                    <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" placeholder="123456" required>
                    <button type="submit" class="btn btn-primary"><?= e(t('verify')) ?></button>
                </form>
            <?php else: ?>
                <p class="muted"><?= e(t('totp_intro')) ?></p>
                <form method="post">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="totp_start">
                    <button type="submit" class="btn"><?= e(t('enable')) ?></button>
                </form>
            <?php endif; ?>
        </section>

        <section class="card" id="passkeys">
            <h2><?= e(t('passkeys')) ?></h2>
            <?php if (!passkey_login_allowed()): ?>
                <p class="muted"><?= e(t('passkeys_unused')) ?></p>
            <?php endif; ?>
            <?php if ($passkeys === []): ?>
                <p class="muted"><?= e(t('passkeys_none')) ?></p>
            <?php else: ?>
                <table class="table">
                    <tbody>
                    <?php foreach ($passkeys as $passkey): ?>
                        <tr>
                            <td><?= e($passkey['name']) ?></td>
                            <td class="muted small"><?= e(t('last_used')) ?>: <?= e(time_ago($passkey['last_used_at'])) ?></td>
                            <td class="right">
                                <form method="post" data-confirm="<?= e(t('confirm_delete')) ?>">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="passkey_delete">
                                    <input type="hidden" name="id" value="<?= (int) $passkey['id'] ?>">
                                    <button type="submit" class="btn btn-small btn-danger"><?= e(t('delete')) ?></button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
            <?php if (passkey_login_allowed()): ?>
            <div class="form-inline">
                <input type="text" id="passkey-name" maxlength="100" placeholder="<?= e(t('passkey_name_placeholder')) ?>">
                <button type="button" class="btn" id="passkey-register"
                        data-error="<?= e(t('passkey_failed')) ?>" data-unsupported="<?= e(t('passkey_unsupported')) ?>">
                    <?= e(t('passkey_add')) ?>
                </button>
            </div>
            <div class="alert alert-error hidden" id="passkey-register-error"></div>
            <?php endif; ?>
        </section>
    </div>

    <section class="card" id="recovery">
        <h2><?= e(t('recovery_codes')) ?></h2>
        <p class="muted"><?= e(t('recovery_codes_intro')) ?></p>

        <?php if ($newRecoveryCodes !== null): ?>
            <div class="alert alert-success">
                <?= e(t('recovery_codes_once')) ?>
                <pre class="config recovery-codes" id="recovery-codes"><?= e(implode("\n", $newRecoveryCodes)) ?></pre>
                <button type="button" class="btn btn-small" data-copy="#recovery-codes" data-copied="<?= e(t('copied')) ?>"><?= e(t('copy')) ?></button>
            </div>
        <?php elseif ($recoveryRemaining > 0): ?>
            <p><span class="badge <?= $recoveryRemaining > 3 ? 'badge-ok' : 'badge-warn' ?>"><?= e(t('recovery_remaining', ['n' => $recoveryRemaining])) ?></span></p>
        <?php else: ?>
            <p><span class="badge badge-warn"><?= e(t('recovery_none')) ?></span></p>
        <?php endif; ?>

        <form method="post" <?= $recoveryRemaining > 0 ? 'data-confirm="' . e(t('confirm_recovery_regenerate')) . '"' : '' ?>>
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="recovery_generate">
            <button type="submit" class="btn"><?= e(t($recoveryRemaining > 0 ? 'recovery_regenerate' : 'recovery_generate')) ?></button>
        </form>
    </section>
    <script src="<?= e(asset('webauthn.js')) ?>"></script>
<?php endif; ?>
<?php
render_footer();
