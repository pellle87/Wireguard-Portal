<?php
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';

$user = require_login();
$options = user_device_options($user);

if (is_post()) {
    csrf_check();
    $action = post_str('action', 50);

    if ($action === 'create') {
        $name = post_str('name', 100);

        try {
            [$profileId, $networkId] = array_map('intval', explode(':', post_str('option', 30) . ':0'));
            $id = device_create($user, $name !== '' ? $name : t('default_device_name'), $profileId, $networkId);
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
    'SELECT d.*, n.name AS network_name, p.name AS profile_name FROM devices d '
    . 'JOIN networks n ON n.id = d.network_id '
    . 'LEFT JOIN profiles p ON p.id = d.profile_id '
    . 'WHERE d.user_id = ? ORDER BY d.created_at',
    [$user['id']]
);
$allowedMap = user_allowed_map($user);
$available = array_filter($options, fn ($option) => !$option['full']);

render_header(t('nav_devices'));
?>
<div class="page-head">
    <h1><?= e(t('my_devices')) ?></h1>
    <span class="muted"><?= e(t('device_count', ['n' => count($devices)])) ?></span>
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
                    <?php if (!empty($device['profile_name'])): ?>
                        <?= e($device['profile_name']) ?> ·
                    <?php endif; ?>
                    <?= e($device['network_name']) ?> · <?= e($device['ip_address']) ?> ·
                    <?= e(t('last_handshake')) ?>: <?= e(time_ago($device['last_handshake_at'])) ?>
                    <?php if ((int) $device['enabled'] === 0): ?>
                        · <span class="badge badge-warn"><?= e(t('disabled')) ?></span>
                    <?php endif; ?>
                    <?php if (!device_allowed($device, $allowedMap)): ?>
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

<?php if ($options === []): ?>
    <div class="card"><p class="muted"><?= e(t('no_networks_for_profile')) ?></p></div>
<?php elseif ($available === []): ?>
    <div class="card"><p class="muted"><?= e(t('all_profiles_full')) ?></p></div>
<?php else: ?>
    <section class="card">
        <h2><?= e(t('add_device')) ?></h2>
        <form method="post" class="form-inline">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="create">
            <input type="text" name="name" maxlength="100" placeholder="<?= e(t('device_name_placeholder')) ?>" required>
            <?php if (count($options) === 1): ?>
                <input type="hidden" name="option" value="<?= (int) $options[0]['profile']['id'] ?>:<?= (int) $options[0]['network']['id'] ?>">
            <?php else: ?>
                <label class="sr-only" for="device-option"><?= e(t('profile')) ?></label>
                <select name="option" id="device-option" required>
                    <?php foreach ($options as $option): ?>
                        <option value="<?= (int) $option['profile']['id'] ?>:<?= (int) $option['network']['id'] ?>" <?= $option['full'] ? 'disabled' : '' ?>>
                            <?= e($option['label']) ?>
                            (<?= e(t('profile_usage', ['n' => $option['used'], 'max' => (int) $option['profile']['max_devices']])) ?><?= $option['full'] ? ', ' . e(t('full_label')) : '' ?>)
                        </option>
                    <?php endforeach; ?>
                </select>
            <?php endif; ?>
            <button type="submit" class="btn btn-primary"><?= e(t('create')) ?></button>
        </form>
        <?php if (count($options) > 1): ?>
            <p class="hint"><?= e(t('choose_profile_hint')) ?></p>
        <?php endif; ?>
    </section>
<?php endif; ?>
<?php
render_footer();
