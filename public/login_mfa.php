<?php
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';

$pendingId = (int) ($_SESSION['pending_uid'] ?? 0);

if ($pendingId === 0 || (int) ($_SESSION['pending_expires'] ?? 0) < time()) {
    unset($_SESSION['pending_uid'], $_SESSION['pending_expires']);
    redirect('login.php');
}

$user = db_one('SELECT * FROM users WHERE id = ?', [$pendingId]);

if ($user === null || account_block_reason($user) !== null) {
    unset($_SESSION['pending_uid']);
    redirect('login.php');
}

$error = null;

if (is_post()) {
    csrf_check();

    $ident = 'totp:' . $user['username'];

    if (login_throttled($ident)) {
        $error = t('too_many_attempts');
    } else {
        $input = post_str('code', 20);

        // A recovery code (10 characters) can be used instead of the app.
        if (strlen(recovery_normalize($input)) === 10) {
            if (recovery_use((int) $user['id'], $input)) {
                clear_failed_logins($ident);
                login_user($user, 'password+recovery');
                flash('warning', t('recovery_used', ['n' => recovery_remaining((int) $user['id'])]));
                redirect('profile.php');
            }

            $step = null;
        } else {
            $secret = decrypt_secret($user['totp_secret_enc']);
            $lastStep = $user['totp_last_step'] === null ? null : (int) $user['totp_last_step'];
            $step = $secret !== null ? totp_verify($secret, $input, $lastStep) : null;
        }

        if ($step === null) {
            record_failed_login($ident);
            audit('login_failed', 'totp', (int) $user['id'], $user['username']);
            $error = t('invalid_code');
        } else {
            db_exec('UPDATE users SET totp_last_step = ? WHERE id = ?', [$step, $user['id']]);
            clear_failed_logins($ident);
            login_user($user, 'password+totp');
            redirect('index.php');
        }
    }
}

render_header(t('mfa_title'), true);
?>
<div class="card login-card">
    <h1><?= e(t('mfa_title')) ?></h1>
    <p class="muted"><?= e(t('mfa_intro')) ?></p>
    <?php if ($error !== null): ?>
        <div class="alert alert-error"><?= e($error) ?></div>
    <?php endif; ?>
    <form method="post" class="form">
        <?= csrf_field() ?>
        <label><?= e(t('code')) ?>
            <input type="text" name="code" autocomplete="one-time-code" maxlength="20" required autofocus>
        </label>
        <p class="hint"><?= e(t('mfa_recovery_hint')) ?></p>
        <button type="submit" class="btn btn-primary btn-block"><?= e(t('verify')) ?></button>
    </form>
    <p><a href="<?= e(url('login.php')) ?>"><?= e(t('back')) ?></a></p>
</div>
<?php
render_footer();
