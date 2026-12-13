<?php
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';

if (!setting_bool('setup_completed') && (int) db_value('SELECT COUNT(*) FROM users') === 0) {
    redirect('setup.php');
}

if (current_user() !== null) {
    redirect('index.php');
}

$localEnabled = setting_bool('local_login_enabled');
$showLocal = $localEnabled || get_str('local') === '1';
$error = null;

if (is_post()) {
    csrf_check();

    $username = post_str('username', 255);
    $password = (string) ($_POST['password'] ?? '');

    if (login_throttled($username)) {
        $error = t('too_many_attempts');
    } else {
        $user = verify_local_password($username, $password);

        // When local login is disabled only administrators may use it (break-glass).
        if ($user !== null && !$localEnabled && $user['role'] !== 'admin') {
            $user = null;
        }

        if ($user === null) {
            record_failed_login($username);
            audit('login_failed', 'local', null, $username);
            $error = t('invalid_credentials');
        } elseif (account_block_reason($user) !== null) {
            $error = account_block_reason($user);
        } else {
            clear_failed_logins($username);

            $hasPasskey = (int) db_value('SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?', [$user['id']]) > 0;

            if ((int) $user['totp_enabled'] === 1) {
                session_regenerate_id(true);
                $_SESSION['pending_uid'] = (int) $user['id'];
                $_SESSION['pending_expires'] = time() + 300;
                redirect('login_mfa.php');
            }

            // With MFA required, a user whose only second factor is a passkey must sign in with it.
            if (setting_bool('local_require_mfa') && $hasPasskey) {
                $error = t('use_passkey');
            } else {
                login_user($user, 'password');
                redirect('index.php');
            }
        }
    }
}

render_header(t('login_title'), true);
?>
<div class="card login-card">
    <h1><?= e(t('login_title')) ?></h1>

    <?php if ($error !== null): ?>
        <div class="alert alert-error"><?= e($error) ?></div>
    <?php endif; ?>

    <?php if (entra_enabled()): ?>
        <a class="btn btn-primary btn-block" href="<?= e(url('auth/entra_login.php')) ?>">
            <?= e(t('login_with', ['provider' => setting('entra_button_label')])) ?>
        </a>
    <?php endif; ?>

    <?php if ($showLocal): ?>
        <?php if (entra_enabled()): ?>
            <div class="divider"><span><?= e(t('or')) ?></span></div>
        <?php endif; ?>

        <form method="post" class="form" action="<?= e(url('login.php' . ($localEnabled ? '' : '?local=1'))) ?>">
            <?= csrf_field() ?>
            <label><?= e(t('username')) ?>
                <input type="text" name="username" required autocomplete="username webauthn" value="<?= e(post_str('username')) ?>">
            </label>
            <label><?= e(t('password')) ?>
                <input type="password" name="password" required autocomplete="current-password">
            </label>
            <button type="submit" class="btn btn-block"><?= e(t('login')) ?></button>
        </form>

        <?php if ($localEnabled): ?>
            <button type="button" class="btn btn-ghost btn-block" id="passkey-login"
                    data-error="<?= e(t('passkey_failed')) ?>" data-unsupported="<?= e(t('passkey_unsupported')) ?>">
                <?= e(t('login_passkey')) ?>
            </button>
            <div class="alert alert-error hidden" id="passkey-error"></div>
        <?php endif; ?>
    <?php endif; ?>

    <?php if (!entra_enabled() && !$showLocal): ?>
        <p class="muted"><?= e(t('no_login_methods')) ?></p>
    <?php endif; ?>
</div>
<script src="<?= e(asset('webauthn.js')) ?>"></script>
<?php
render_footer();
