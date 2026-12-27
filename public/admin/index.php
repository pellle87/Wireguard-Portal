<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

$admin = require_admin();

if (is_post()) {
    csrf_check();

    if (post_str('action') === 'sync_now') {
        jobs_run_due(true);

        foreach (identity_jobs() as $label => $name) {
            $job = db_one('SELECT * FROM jobs WHERE name = ?', [$name]);

            if ($job !== null && $job['last_status'] === 'ok') {
                flash('success', $label . ': ' . t('sync_done') . ' (' . $job['last_message'] . ')');
            } else {
                flash('error', $label . ': ' . t('sync_failed') . ': ' . ($job['last_message'] ?? '-'));
            }
        }
    }

    redirect('admin/index.php');
}

$stats = [
    'users' => (int) db_value('SELECT COUNT(*) FROM users'),
    'sso' => (int) db_value("SELECT COUNT(*) FROM users WHERE auth_source IN ('entra', 'oidc')"),
    'disabled' => (int) db_value("SELECT COUNT(*) FROM users WHERE status = 'disabled'"),
    'devices' => (int) db_value('SELECT COUNT(*) FROM devices'),
    'online' => (int) db_value('SELECT COUNT(*) FROM devices WHERE last_handshake_at > (NOW() - INTERVAL 3 MINUTE)'),
];

$agentSeen = setting('agent_last_seen');
$agentOnline = $agentSeen !== '' && strtotime($agentSeen) > time() - 120;
$liveSeen = setting('agent_live_seen');
$agentLive = $liveSeen !== '' && strtotime($liveSeen) > time() - 120;

// All tunnels: connected first, then by most recent handshake.
$tunnels = db_all(
    'SELECT d.*, u.username, u.display_name, n.name AS network_name, p.name AS profile_name, '
    . '(d.last_handshake_at IS NOT NULL AND d.last_handshake_at > (NOW() - INTERVAL 3 MINUTE)) AS is_online '
    . 'FROM devices d '
    . 'JOIN users u ON u.id = d.user_id '
    . 'JOIN networks n ON n.id = d.network_id '
    . 'LEFT JOIN profiles p ON p.id = d.profile_id '
    . 'ORDER BY is_online DESC, d.last_handshake_at IS NULL, d.last_handshake_at DESC, u.username, d.name'
);
$allowedByUser = wg_allowed_by_user();

render_header(t('nav_admin'));
?>
<h1><?= e(t('nav_overview')) ?></h1>

<?php if (!wg_is_ready()): ?>
    <div class="alert alert-warning"><?= e(t('admin_server_not_ready')) ?></div>
<?php endif; ?>
<?php if (!update_is_docker() && update_available()): ?>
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
    <div class="stat"><span class="stat-value"><?= $stats['sso'] ?></span><span class="stat-label"><?= e(t('sso_accounts')) ?></span></div>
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
            <?php $interfaceNetworks = wg_interface_networks(); ?>
            <?php foreach (wg_interfaces_all() as $interface): ?>
                <?php if (!isset($interfaceNetworks[(int) $interface['id']])) {
                    continue;
                } ?>
                <dt class="mono"><?= e($interface['name']) ?></dt>
                <dd class="small">
                    <span class="mono"><?= e(setting('wg_endpoint_host') !== '' ? wg_endpoint($interface) : ':' . $interface['listen_port']) ?></span>
                    – <?= e(implode(', ', array_map(fn ($n) => $n['name'] . ' ' . $n['cidr'], $interfaceNetworks[(int) $interface['id']]))) ?>
                    <br>
                    <?php $pubkey = wg_interface_pubkey($interface); ?>
                    <span class="mono muted"><?= e(wg_valid_key($pubkey) ? $pubkey : t('waiting_for_agent')) ?></span>
                </dd>
            <?php endforeach; ?>
        </dl>
    </section>

    <section class="card">
        <h2><?= e(t('identity_sync')) ?></h2>
        <?php if (identity_jobs() === []): ?>
            <p class="muted"><?= e(t('identity_not_configured')) ?></p>
        <?php else: ?>
            <?php foreach (identity_jobs() as $label => $name): ?>
                <?php $job = db_one('SELECT * FROM jobs WHERE name = ?', [$name]); ?>
                <h3><?= e($label) ?></h3>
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
            <?php endforeach; ?>
            <form method="post">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="sync_now">
                <button type="submit" class="btn"><?= e(t('sync_now')) ?></button>
            </form>
        <?php endif; ?>
    </section>
</div>

<section class="card" id="tunnels">
    <div class="page-head">
        <h2><?= e(t('tunnels_title')) ?></h2>
        <input type="search" class="table-filter" data-filter="#tunnel-table" placeholder="<?= e(t('search')) ?>">
    </div>
    <?php if ($tunnels === []): ?>
        <p class="muted"><?= e(t('no_tunnels')) ?></p>
    <?php else: ?>
        <table class="table" id="tunnel-table">
            <thead>
            <tr>
                <th><?= e(t('status')) ?></th>
                <th><?= e(t('user')) ?></th>
                <th><?= e(t('device')) ?></th>
                <th><?= e(t('profile')) ?> / <?= e(t('network')) ?></th>
                <th>IP</th>
                <th><?= e(t('last_connected')) ?></th>
                <th><?= e(t('traffic')) ?></th>
            </tr>
            </thead>
            <tbody>
            <?php foreach ($tunnels as $tunnel): ?>
                <?php
                $userAllowed = $allowedByUser[(int) $tunnel['user_id']] ?? null;
                $off = (int) $tunnel['enabled'] === 0 || $userAllowed === null || !device_allowed($tunnel, $userAllowed);

                if ($off) {
                    $badgeClass = 'badge';
                    $badgeText = t('tunnel_off');
                } elseif ((int) $tunnel['is_online'] === 1) {
                    $badgeClass = 'badge badge-ok';
                    $badgeText = t('online');
                } else {
                    $badgeClass = 'badge';
                    $badgeText = t('offline');
                }
                ?>
                <tr>
                    <td><span class="<?= $badgeClass ?>"><?= e($badgeText) ?></span></td>
                    <td>
                        <a href="<?= e(url('admin/users.php?id=' . (int) $tunnel['user_id'])) ?>"><?= e($tunnel['display_name'] ?: $tunnel['username']) ?></a>
                    </td>
                    <td><?= e($tunnel['name']) ?></td>
                    <td class="small"><?= e(($tunnel['profile_name'] ?? '–') . ' / ' . $tunnel['network_name']) ?></td>
                    <td class="mono small"><?= e($tunnel['ip_address']) ?></td>
                    <td class="nowrap">
                        <?php if ($tunnel['last_handshake_at'] === null): ?>
                            <span class="muted"><?= e(t('never')) ?></span>
                        <?php else: ?>
                            <?php
                            $relative = time_ago($tunnel['last_handshake_at']);
                            $absolute = format_datetime($tunnel['last_handshake_at']);
                            $details = array_filter([
                                $relative !== $absolute ? $absolute : null,
                                $tunnel['last_endpoint'] ?: null,
                            ]);
                            ?>
                            <?= e($relative) ?>
                            <?php if ($details !== []): ?>
                                <div class="small muted" title="<?= e(t('from_address')) ?>"><?= e(implode(' · ', $details)) ?></div>
                            <?php endif; ?>
                        <?php endif; ?>
                    </td>
                    <td class="small nowrap">↓ <?= e(format_bytes((int) $tunnel['rx_bytes'])) ?> ↑ <?= e(format_bytes((int) $tunnel['tx_bytes'])) ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    <?php endif; ?>
</section>
<?php
render_footer();
