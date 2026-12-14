<?php
declare(strict_types=1);

/*
 * Sign-in with a recovery code, for local accounts that lost their passkey or
 * authenticator app. When password sign-in is on, the password is needed
 * too; the code replaces the second factor. Afterwards the user must
 * register a new passkey (or authenticator app) before doing anything else.
 */

require dirname(__DIR__) . '/src/bootstrap.php';

if (current_user() !== null) {
    redirect('index.php');
}

$localEnabled = setting_bool('local_login_enabled');
$passwordAllowed = password_login_allowed();
$passkeyAllowed = passkey_login_allowed();
$error = null;

// Only SSO left: a recovery code has nothing to restore.
if (!$passwordAllowed && !$passkeyAllowed) {
    redirect('login.php');
}

if (is_post()) {
    csrf_check();

    $username = post_str('username', 255);
    $code = post_str('code', 20);
    $ident = 'recovery:' . $username;

    if (login_throttled($ident)) {
        $error = t('too_many_attempts');
    } else {
        $user = db_one("SELECT * FROM users WHERE auth_source = 'local' AND username = ?", [$username]);
        $valid = $user !== null;

        // Both checks always run, so the response time doesn't reveal which one failed.
        if ($passwordAllowed && $valid && $user['password_hash'] !== null) {
            $valid = verify_local_password($username, (string) ($_POST['password'] ?? '')) !== null;
        } elseif ($passwordAllowed) {
            verify_local_password('', (string) ($_POST['password'] ?? ''));
        }

        // With local sign-in turned off only administrators may sign in locally.
        if ($valid && !$localEnabled && $user['role'] !== 'admin') {
            $valid = false;
        }

        $valid = $valid && recovery_use((int) $user['id'], $code);

        if (!$valid) {
            record_failed_login($ident);
            audit('login_failed', 'recovery code', $user['id'] ?? null, $username);
            $error = t('invalid_recovery');
        } elseif (account_block_reason($user) !== null) {
            $error = account_block_reason($user);
        } else {
            clear_failed_logins($ident);
            login_user($user, 'recovery');

            // A new passkey is the only way back in when passwords are off.
            $_SESSION['mfa_setup_required'] = $passwordAllowed ? true : 'passkey';

            // With passkeys off, the authenticator app is the way back in.
            if (!$passkeyAllowed) {
                $_SESSION['mfa_setup_required'] = 'totp';
            }
            redirect('profile.php');
        }
    }
}

render_header(t('recovery_login_title'), true);
?>
<div class="card login-card">
    <h1><?= e(t('recovery_login_title')) ?></h1>
    <p class="muted"><?= e(t($passwordAllowed ? 'recovery_login_intro_password' : 'recovery_login_intro')) ?></p>

    <?php if ($error !== null): ?>
        <div class="alert alert-error"><?= e($error) ?></div>
    <?php endif; ?>

    <form method="post" class="form">
        <?= csrf_field() ?>
        <label><?= e(t('username')) ?>
            <input type="text" name="username" required autocomplete="username" value="<?= e(post_str('username')) ?>">
        </label>
        <?php if ($passwordAllowed): ?>
            <label><?= e(t('password')) ?>
                <input type="password" name="password" autocomplete="current-password">
            </label>
        <?php endif; ?>
        <label><?= e(t('recovery_code')) ?>
            <input type="text" name="code" required autocomplete="one-time-code" spellcheck="false"
                   placeholder="XXXXX-XXXXX" maxlength="20" data-bwignore data-1p-ignore data-lpignore="true">
        </label>
        <button type="submit" class="btn btn-primary btn-block"><?= e(t('login')) ?></button>
    </form>
    <p><a href="<?= e(url('login.php' . ($localEnabled ? '' : '?local=1'))) ?>"><?= e(t('back')) ?></a></p>
</div>
<?php
render_footer();
