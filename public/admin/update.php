<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

$admin = require_admin();

// Containers are updated by pulling a new image, not from inside the app.
if (update_is_docker()) {
    redirect('admin/index.php');
}

// Download of a backup (contains the database: administrators only, unguessable name).
$download = get_str('download', 120);

if ($download !== '') {
    $path = backup_path($download);

    if ($path === null) {
        http_response_code(404);
        exit;
    }

    audit('backup_downloaded', $download);
    header('Content-Type: application/zip');
    header('Content-Disposition: attachment; filename="' . $download . '"');
    header('Content-Length: ' . filesize($path));
    header('Cache-Control: no-store');
    readfile($path);
    exit;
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

        if ($action === 'backup') {
            $name = backup_create('manual');
            flash('success', t('backup_created_msg', ['name' => $name]));
        }

        if ($action === 'restore') {
            $version = backup_restore(post_str('name', 120));
            flash('success', t('backup_restored_msg', ['version' => $version]));
        }

        if ($action === 'delete_backup') {
            $name = post_str('name', 120);
            $path = backup_path($name);

            if ($path !== null && @unlink($path)) {
                audit('backup_deleted', $name);
                flash('success', t('backup_deleted_msg'));
            }
        }

        if ($action === 'backup_dir') {
            $dir = rtrim(post_str('backup_dir', 240), '/');

            if ($dir === '') {
                setting_set('backup_dir', '');
                flash('success', t('backup_dir_reset'));
            } elseif (!str_starts_with($dir, '/') || str_contains($dir, '..') || str_contains($dir, "\0")) {
                flash('error', t('backup_dir_invalid'));
            } else {
                if (!is_dir($dir)) {
                    @mkdir($dir, 0750, true);
                }

                if (is_dir($dir) && is_writable($dir)) {
                    setting_set('backup_dir', $dir);
                    audit('backup_dir_changed', $dir);
                    flash('success', t('backup_dir_saved', ['dir' => $dir]));
                } else {
                    flash('error', t('backup_dir_not_writable', ['dir' => $dir]));
                }
            }
        }
    } catch (Throwable $e) {
        audit($action === 'install' ? 'update_failed' : 'backup_failed', $e->getMessage());
        flash('error', t($action === 'install' ? 'update_failed' : 'backup_failed') . ': ' . $e->getMessage());
    }

    redirect('admin/update.php');
}

$info = update_info();
$available = update_available();
$lastCheck = (int) setting('update_last_check', '0');
$preflight = update_preflight();
$permissions = $preflight['permissions'];
$ready = $preflight['blocking'] === [];
$backupDir = backup_dir();
$backups = backup_list();
$phpGroup = $permissions['groups'][0] ?? $permissions['user'];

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
            <p class="muted"><?= e(t('update_install_help')) ?></p>
            <?php if ($ready): ?>
                <form method="post" data-confirm="<?= e(t('confirm_update')) ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="install">
                    <button type="submit" class="btn btn-primary"><?= e(t('install_update')) ?></button>
                </form>
            <?php else: ?>
                <div class="alert alert-error"><?= e(t('update_blocked')) ?></div>
            <?php endif; ?>
            <p><a href="<?= e($info['html_url']) ?>" rel="noopener noreferrer" target="_blank"><?= e(t('release_on_github')) ?></a></p>
        <?php endif; ?>
    </section>
</div>

<section class="card">
    <h2><?= e(t('preflight_title')) ?></h2>
    <?php if ($ready && $preflight['warnings'] === []): ?>
        <div class="alert alert-success"><?= e(t('preflight_ok')) ?></div>
    <?php endif; ?>

    <?php foreach ($preflight['blocking'] as $problem): ?>
        <div class="alert alert-error"><?= e($problem) ?></div>
    <?php endforeach; ?>
    <?php foreach ($preflight['warnings'] as $warning): ?>
        <div class="alert alert-warning"><?= e($warning) ?></div>
    <?php endforeach; ?>

    <dl class="kv">
        <dt><?= e(t('php_runs_as')) ?></dt>
        <dd><?= e($permissions['user']) ?> (<?= e(t('groups')) ?>: <?= e(implode(', ', $permissions['groups']) ?: '–') ?>)</dd>
        <dt><?= e(t('install_folder')) ?></dt>
        <dd><code><?= e(APP_ROOT) ?></code> – <?= e($permissions['owner'] . ':' . $permissions['group']) ?>, <?= e($permissions['mode']) ?></dd>
        <dt>config.php</dt>
        <dd><?= e($permissions['config_mode'] ?? '–') ?></dd>
        <dt><?= e(t('backup_folder')) ?></dt>
        <dd><code><?= e($backupDir ?? '–') ?></code></dd>
    </dl>

    <?php if ($permissions['bad'] !== [] || $permissions['config_world_readable']): ?>
        <p><?= e(t('preflight_fix')) ?></p>
        <pre class="config">sudo chown -R root:<?= e($phpGroup) ?> <?= e(APP_ROOT) ?>

sudo find <?= e(APP_ROOT) ?> -type d -exec chmod 2770 {} +
sudo find <?= e(APP_ROOT) ?> -type f -exec chmod 660 {} +
sudo chmod 640 <?= e(APP_ROOT) ?>/config.php</pre>
    <?php endif; ?>
</section>

<section class="card">
    <h2><?= e(t('backups')) ?></h2>
    <p class="muted"><?= e(t('backups_help')) ?></p>

    <?php if ($backups !== []): ?>
        <table class="table">
            <thead>
                <tr>
                    <th><?= e(t('created')) ?></th>
                    <th><?= e(t('version')) ?></th>
                    <th><?= e(t('backup_reason')) ?></th>
                    <th><?= e(t('size')) ?></th>
                    <th></th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($backups as $backup): ?>
                    <tr>
                        <td><?= e(date('Y-m-d H:i', $backup['time'])) ?></td>
                        <td><?= e($backup['version']) ?></td>
                        <td><?= e(t('backup_reason_' . ($backup['reason'] ?: 'manual'))) ?></td>
                        <td><?= e(number_format($backup['size'] / 1048576, 1)) ?> MB</td>
                        <td class="right nowrap">
                            <a class="btn btn-small" href="<?= e(url('admin/update.php?download=' . rawurlencode($backup['name']))) ?>"><?= e(t('download')) ?></a>
                            <?php if ($ready): ?>
                                <form method="post" class="form-inline" data-confirm="<?= e(t('confirm_restore', ['version' => $backup['version']])) ?>">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="restore">
                                    <input type="hidden" name="name" value="<?= e($backup['name']) ?>">
                                    <button type="submit" class="btn btn-small"><?= e(t('restore')) ?></button>
                                </form>
                            <?php endif; ?>
                            <form method="post" class="form-inline" data-confirm="<?= e(t('confirm_delete_backup')) ?>">
                                <?= csrf_field() ?>
                                <input type="hidden" name="action" value="delete_backup">
                                <input type="hidden" name="name" value="<?= e($backup['name']) ?>">
                                <button type="submit" class="btn btn-small btn-danger"><?= e(t('delete')) ?></button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    <?php else: ?>
        <p class="muted"><?= e(t('no_backups')) ?></p>
    <?php endif; ?>

    <?php if ($backupDir !== null): ?>
        <form method="post" class="form-inline">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="backup">
            <button type="submit" class="btn btn-primary"><?= e(t('backup_now')) ?></button>
        </form>
    <?php endif; ?>

    <h3><?= e(t('backup_folder')) ?></h3>
    <form method="post" class="form-inline">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="backup_dir">
        <input type="text" name="backup_dir" value="<?= e(setting('backup_dir')) ?>" placeholder="<?= e(dirname(APP_ROOT) . '/wgportal-backups') ?>" autocomplete="off">
        <button type="submit" class="btn"><?= e(t('save')) ?></button>
    </form>
    <p class="muted"><?= e(t('backup_dir_help')) ?></p>
</section>

<?php if ($available && !empty($info['notes'])): ?>
    <section class="card">
        <h2><?= e(t('release_notes')) ?></h2>
        <pre class="notes"><?= e($info['notes']) ?></pre>
    </section>
<?php endif; ?>
<?php
render_footer();
