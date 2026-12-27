<?php
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';

$user = require_login();

// Only the owner can see a device's configuration (it contains the private key).
$device = db_one('SELECT * FROM devices WHERE id = ? AND user_id = ?', [get_int('id'), $user['id']]);

if ($device === null) {
    http_response_code(404);
    exit(t('not_found'));
}

if (!wg_is_ready(network_get((int) $device['network_id']))) {
    flash('warning', t('server_not_ready'));
    redirect('index.php');
}

$config = device_client_config($device);

header('Cache-Control: no-store');

if (get_str('download') === '1') {
    audit('config_downloaded', 'device=' . $device['id'], (int) $user['id']);
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="' . device_filename($device) . '"');
    echo $config;
    exit;
}

audit('config_viewed', 'device=' . $device['id'], (int) $user['id']);
$qr = qr_data_uri($config);

render_header($device['name']);
?>
<div class="page-head">
    <h1><?= e($device['name']) ?></h1>
    <a href="<?= e(url('index.php')) ?>">← <?= e(t('back')) ?></a>
</div>

<div class="grid-2">
    <section class="card center">
        <h2><?= e(t('mobile')) ?></h2>
        <p class="muted"><?= e(t('qr_help')) ?></p>
        <?php if ($qr !== null): ?>
            <img class="qr" src="<?= e($qr) ?>" alt="WireGuard QR">
        <?php else: ?>
            <div class="alert alert-warning"><?= e(t('qr_unavailable')) ?></div>
        <?php endif; ?>
    </section>

    <section class="card">
        <h2><?= e(t('computer')) ?></h2>
        <p class="muted"><?= e(t('config_help')) ?></p>
        <p>
            <a class="btn btn-primary" href="<?= e(url('device.php?id=' . (int) $device['id'] . '&download=1')) ?>">
                <?= e(t('download_config')) ?>
            </a>
            <button type="button" class="btn btn-ghost" data-toggle="#config-text"><?= e(t('show_text')) ?></button>
        </p>
        <div id="config-text" class="hidden">
            <pre class="config" id="config-pre"><?= e($config) ?></pre>
            <button type="button" class="btn btn-small" data-copy="#config-pre" data-copied="<?= e(t('copied')) ?>"><?= e(t('copy')) ?></button>
        </div>
        <p class="small muted"><?= e(t('config_secret_warning')) ?></p>
    </section>
</div>
<?php
render_footer();
