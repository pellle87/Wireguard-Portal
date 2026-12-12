<?php
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';

// Only available once: before the first administrator has been created.
if (setting_bool('setup_completed') || (int) db_value('SELECT COUNT(*) FROM users') > 0) {
    setting_set('setup_completed', '1');
    redirect('login.php');
}

$error = null;

if (is_post()) {
    csrf_check();

    $username = post_str('username', 100);
    $password = (string) ($_POST['password'] ?? '');
    $confirm = (string) ($_POST['password_confirm'] ?? '');

    if (!preg_match('/^[A-Za-z0-9._@-]{3,100}$/', $username)) {
        $error = t('invalid_username');
    } elseif (!password_is_strong_enough($password)) {
        $error = t('password_too_short');
    } elseif (!hash_equals($password, $confirm)) {
        $error = t('password_mismatch');
    } else {
        db_exec(
            "INSERT INTO users (auth_source, username, display_name, password_hash, role, first_device_created) "
            . "VALUES ('local', ?, ?, ?, 'admin', 1)",
            [$username, $username, hash_password($password)]
        );
        setting_set('setup_completed', '1');
        audit('setup', 'first admin created', (int) db()->lastInsertId(), $username);
        flash('success', t('setup_done'));
        redirect('login.php');
    }
}

render_header(t('setup_title'), true);
?>
<div class="card">
    <h1><?= e(t('setup_title')) ?></h1>
    <p class="muted"><?= e(t('setup_intro')) ?></p>
    <?php if ($error !== null): ?>
        <div class="alert alert-error"><?= e($error) ?></div>
    <?php endif; ?>
    <form method="post" class="form">
        <?= csrf_field() ?>
        <label><?= e(t('username')) ?>
            <input type="text" name="username" required autocomplete="username" value="<?= e(post_str('username')) ?>">
        </label>
        <label><?= e(t('password')) ?>
            <input type="password" name="password" required minlength="12" autocomplete="new-password">
        </label>
        <label><?= e(t('password_confirm')) ?>
            <input type="password" name="password_confirm" required minlength="12" autocomplete="new-password">
        </label>
        <button type="submit" class="btn btn-primary"><?= e(t('setup_create')) ?></button>
    </form>
</div>
<?php
render_footer();
