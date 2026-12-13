<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

$admin = require_admin();

if (is_post()) {
    csrf_check();

    if (post_str('action') === 'sync_now') {
        jobs_run_due(true);
        $job = db_one("SELECT * FROM jobs WHERE name = 'entra_sync'");

        if ($job !== null && $job['last_status'] === 'ok') {
            flash('success', t('sync_done') . ' (' . $job['last_message'] . ')');
        } else {
            flash('error', t('sync_failed') . ': ' . ($job['last_message'] ?? '-'));
        }
    }

    redirect('admin/index.php');
}

$stats = [
    'users' => (int) db_value('SELECT COUNT(*) FROM users'),
    'entra' => (int) db_value("SELECT COUNT(*) FROM users WHERE auth_source = 'entra'"),
    'disabled' => (int) db_value("SELECT COUNT(*) FROM users WHERE status = 'disabled'"),
    'devices' => (int) db_value('SELECT COUNT(*) FROM devices'),
    'online' => (int) db_value('SELECT COUNT(*) FROM devices WHERE last_handshake_at > (NOW() - INTERVAL 3 MINUTE)'),
];

$agentSeen = setting('agent_last_seen');
$agentOnline = $agentSeen !== '' && strtotime($agentSeen) > time() - 120;
$liveSeen = setting('agent_live_seen');
$agentLive = $liveSeen !== '' && strtotime($liveSeen) > time() - 120;
$job = db_one("SELECT * FROM jobs WHERE name = 'entra_sync'");

render_header(t('nav_admin'));
?>
<h1><?= e(t('nav_overview')) ?></h1>

<?php if (!wg_is_ready()): ?>
    <div class="alert alert-warning"><?= e(t('admin_server_not_ready')) ?></div>
<?php endif; ?>
<?php if (update_available()): ?>
    <div class="alert alert-warning">
        <?= e(t('update_available', ['version' => update_info()['version']])) ?>
        – <a href="<?= e(url('admin/update.php')) ?>"><?= e(t('nav_update')) ?></a>
    </div>
<?php endif; ?>
<?php if (qr_binary() === null): ?>
    <div class="alert alert-warning"><?= e(t('qrencode_missing')) ?></div>
<?php endif; ?>

<div class="stats">
    <div class="stat"><span class="stat-value"><?= $stats['users'] ?></span><span class="stat-label"><?= e(t('nav_users')) ?></span></div>
    <div class="stat"><span class="stat-value"><?= $stats['entra'] ?></span><span class="stat-label">Microsoft 365</span></div>
    <div class="stat"><span class="stat-value"><?= $stats['disabled'] ?></span><span class="stat-label"><?= e(t('disabled')) ?></span></div>
    <div class="stat"><span class="stat-value"><?= $stats['devices'] ?></span><span class="stat-label"><?= e(t('devices')) ?></span></div>
    <div class="stat"><span class="stat-value"><?= $stats['online'] ?></span><span class="stat-label"><?= e(t('online_now')) ?></span></div>
</div>

<div class="grid-2">
    <section class="card">
        <h2><?= e(t('wg_server')) ?></h2>
        <dl class="kv">
            <dt><?= e(t('agent')) ?></dt>
            <dd>
                <span class="badge <?= $agentOnline ? 'badge-ok' : 'badge-warn' ?>"><?= e($agentOnline ? t('online') : t('offline')) ?></span>
                <span class="muted small"><?= e(time_ago($agentSeen ?: null)) ?> <?= e(setting('agent_last_ip')) ?></span>
            </dd>
            <dt><?= e(t('live_updates')) ?></dt>
            <dd>
                <span class="badge <?= $agentLive ? 'badge-ok' : 'badge-warn' ?>"><?= e($agentLive ? t('live_on') : t('live_off')) ?></span>
            </dd>
            <dt><?= e(t('endpoint')) ?></dt><dd class="mono"><?= e(setting('wg_endpoint_host') !== '' ? wg_endpoint() : '–') ?></dd>
            <dt><?= e(t('networks')) ?></dt>
            <dd class="mono small">
                <?php foreach (networks_all() as $network): ?>
                    <?= e($network['name']) ?>: <?= e($network['cidr']) ?><br>
                <?php endforeach; ?>
            </dd>
            <dt><?= e(t('server_pubkey')) ?></dt><dd class="mono small"><?= e(wg_server_pubkey() ?: '–') ?></dd>
        </dl>
    </section>

    <section class="card">
        <h2><?= e(t('entra_sync')) ?></h2>
        <?php if (!entra_enabled()): ?>
            <p class="muted"><?= e(t('entra_not_configured')) ?></p>
        <?php else: ?>
            <dl class="kv">
                <dt><?= e(t('last_run')) ?></dt><dd><?= e(time_ago($job['last_run_at'] ?? null)) ?></dd>
                <dt><?= e(t('status')) ?></dt>
                <dd>
                    <?php if ($job !== null): ?>
                        <span class="badge <?= $job['last_status'] === 'ok' ? 'badge-ok' : 'badge-warn' ?>"><?= e($job['last_status']) ?></span>
                        <span class="small muted"><?= e($job['last_message']) ?></span>
                    <?php else: ?>
                        –
                    <?php endif; ?>
                </dd>
            </dl>
            <form method="post">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="sync_now">
                <button type="submit" class="btn"><?= e(t('sync_now')) ?></button>
            </form>
        <?php endif; ?>
    </section>
</div>
<?php
render_footer();
