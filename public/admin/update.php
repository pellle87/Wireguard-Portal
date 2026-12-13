<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

$admin = require_admin();

// Containers are updated by pulling a new image, not from inside the app.
if (update_is_docker()) {
    redirect('admin/index.php');
}

if (is_post()) {
    csrf_check();
    $action = post_str('action', 20);

    try {
        if ($action === 'check') {
            update_check(true);
            flash('success', t('update_checked'));
        }

        if ($action === 'install') {
            $result = update_install();
            flash('success', t('update_installed', ['version' => $result]));
        }
    } catch (Throwable $e) {
        audit('update_failed', $e->getMessage());
        flash('error', t('update_failed') . ': ' . $e->getMessage());
    }

    redirect('admin/update.php');
}

$info = update_info();
$available = update_available();
$lastCheck = (int) setting('update_last_check', '0');

render_header(t('nav_update'));
?>
<h1><?= e(t('nav_update')) ?></h1>

<div class="grid-2">
    <section class="card">
        <h2><?= e(t('version')) ?></h2>
        <dl class="kv">
            <dt><?= e(t('installed_version')) ?></dt><dd><?= e(APP_VERSION) ?></dd>
            <dt><?= e(t('latest_version')) ?></dt><dd><?= e($info['version'] ?? '–') ?></dd>
            <dt><?= e(t('last_checked')) ?></dt><dd><?= e($lastCheck > 0 ? time_ago(date('Y-m-d H:i:s', $lastCheck)) : t('never')) ?></dd>
            <dt><?= e(t('signatures')) ?></dt>
            <dd>Ed25519 + <?= e(update_mldsa_supported() ? 'ML-DSA-65' : 'ML-DSA-65 (' . t('mldsa_unavailable') . ')') ?></dd>
        </dl>
        <form method="post" class="form-inline">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="check">
            <button type="submit" class="btn"><?= e(t('check_updates')) ?></button>
        </form>
    </section>

    <section class="card">
        <h2><?= e($available ? t('update_available', ['version' => $info['version']]) : t('up_to_date')) ?></h2>
        <?php if ($available): ?>
            <?php if (update_is_docker()): ?>
                <p><?= e(t('update_docker')) ?></p>
                <pre class="config">docker compose pull
docker compose up -d</pre>
            <?php else: ?>
                <p class="muted"><?= e(t('update_install_help')) ?></p>
                <form method="post" data-confirm="<?= e(t('confirm_update')) ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="install">
                    <button type="submit" class="btn btn-primary"><?= e(t('install_update')) ?></button>
                </form>
            <?php endif; ?>
            <p><a href="<?= e($info['html_url']) ?>" rel="noopener noreferrer" target="_blank"><?= e(t('release_on_github')) ?></a></p>
        <?php endif; ?>
    </section>
</div>

<?php if ($available && !empty($info['notes'])): ?>
    <section class="card">
        <h2><?= e(t('release_notes')) ?></h2>
        <pre class="notes"><?= e($info['notes']) ?></pre>
    </section>
<?php endif; ?>
<?php
render_footer();
