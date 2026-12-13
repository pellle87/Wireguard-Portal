<?php
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';

$user = require_login();
$profile = effective_profile($user);
$maxDevices = $profile !== null ? (int) $profile['max_devices'] : 1;
$networks = user_networks($user);

if (is_post()) {
    csrf_check();
    $action = post_str('action', 50);

    if ($action === 'create') {
        $name = post_str('name', 100);

        try {
            $id = device_create($user, $name !== '' ? $name : t('default_device_name'), post_int('network_id'));
            redirect('device.php?id=' . $id);
        } catch (RuntimeException $e) {
            flash('error', $e->getMessage());
        }
    }

    if ($action === 'rename') {
        $name = post_str('name', 100);

        if ($name !== '') {
            db_exec('UPDATE devices SET name = ? WHERE id = ? AND user_id = ?', [$name, post_int('id'), $user['id']]);
        }
    }

    if ($action === 'delete') {
        $device = db_one('SELECT id FROM devices WHERE id = ? AND user_id = ?', [post_int('id'), $user['id']]);

        if ($device !== null) {
            device_delete((int) $device['id']);
            flash('success', t('device_deleted'));
        }
    }

    redirect('index.php');
}

$devices = db_all(
    'SELECT d.*, n.name AS network_name FROM devices d JOIN networks n ON n.id = d.network_id '
    . 'WHERE d.user_id = ? ORDER BY d.created_at',
    [$user['id']]
);
$allowedNetworkIds = array_map('intval', array_column($networks, 'id'));

render_header(t('nav_devices'));
?>
<div class="page-head">
    <h1><?= e(t('my_devices')) ?></h1>
    <span class="muted"><?= e(t('devices_used', ['n' => count($devices), 'max' => $maxDevices])) ?></span>
</div>

<?php if (!empty($user['expires_at'])): ?>
    <div class="alert alert-warning">
        <?= e(t('your_account_expires', [
            'date' => format_datetime($user['expires_at']),
            'time' => expiry_remaining((string) $user['expires_at']),
        ])) ?>
    </div>
<?php endif; ?>

<?php if (!wg_is_ready()): ?>
    <div class="alert alert-warning"><?= e(t('server_not_ready')) ?></div>
<?php endif; ?>

<?php if ($devices === []): ?>
    <div class="card"><p class="muted"><?= e(t('no_devices')) ?></p></div>
<?php endif; ?>

<div class="device-list">
    <?php foreach ($devices as $device): ?>
        <div class="card device">
            <div class="device-main">
                <h3><?= e($device['name']) ?></h3>
                <div class="muted small">
                    <?= e($device['network_name']) ?> · <?= e($device['ip_address']) ?> ·
                    <?= e(t('last_handshake')) ?>: <?= e(time_ago($device['last_handshake_at'])) ?>
                    <?php if ((int) $device['enabled'] === 0): ?>
                        · <span class="badge badge-warn"><?= e(t('disabled')) ?></span>
                    <?php endif; ?>
                    <?php if (!in_array((int) $device['network_id'], $allowedNetworkIds, true)): ?>
                        · <span class="badge badge-warn"><?= e(t('network_no_longer_allowed')) ?></span>
                    <?php endif; ?>
                </div>
            </div>
            <div class="device-actions">
                <a class="btn btn-primary btn-small" href="<?= e(url('device.php?id=' . (int) $device['id'])) ?>"><?= e(t('show_config')) ?></a>
                <button type="button" class="btn btn-small btn-ghost" data-toggle="#rename-<?= (int) $device['id'] ?>"><?= e(t('rename')) ?></button>
                <form method="post" data-confirm="<?= e(t('confirm_device_delete')) ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="delete">
                    <input type="hidden" name="id" value="<?= (int) $device['id'] ?>">
                    <button type="submit" class="btn btn-small btn-danger"><?= e(t('delete')) ?></button>
                </form>
            </div>
            <form method="post" class="form-inline hidden" id="rename-<?= (int) $device['id'] ?>">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="rename">
                <input type="hidden" name="id" value="<?= (int) $device['id'] ?>">
                <input type="text" name="name" maxlength="100" value="<?= e($device['name']) ?>" required>
                <button type="submit" class="btn btn-small"><?= e(t('save')) ?></button>
            </form>
        </div>
    <?php endforeach; ?>
</div>

<?php if ($networks === []): ?>
    <div class="card"><p class="muted"><?= e(t('no_networks_for_profile')) ?></p></div>
<?php elseif (count($devices) < $maxDevices): ?>
    <section class="card">
        <h2><?= e(t('add_device')) ?></h2>
        <form method="post" class="form-inline">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="create">
            <input type="text" name="name" maxlength="100" placeholder="<?= e(t('device_name_placeholder')) ?>" required>
            <?php if (count($networks) === 1): ?>
                <input type="hidden" name="network_id" value="<?= (int) $networks[0]['id'] ?>">
            <?php else: ?>
                <select name="network_id" required>
                    <?php foreach ($networks as $network): ?>
                        <option value="<?= (int) $network['id'] ?>" <?= (int) $network['id'] === (int) ($profile['default_network_id'] ?? 0) ? 'selected' : '' ?>>
                            <?= e($network['name']) ?><?= !empty($network['description']) ? ' – ' . e($network['description']) : '' ?>
                        </option>
                    <?php endforeach; ?>
                </select>
            <?php endif; ?>
            <button type="submit" class="btn btn-primary"><?= e(t('create')) ?></button>
        </form>
    </section>
<?php endif; ?>
<?php
render_footer();
