<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

$admin = require_admin();
$networks = networks_all();

if (is_post()) {
    csrf_check();
    $action = post_str('action', 20);
    $id = post_int('id');

    if ($action === 'save') {
        $name = post_str('name', 100);
        $group = strtolower(post_str('entra_group_id', 36));
        $validNetworkIds = array_map('intval', array_column($networks, 'id'));
        $selected = array_map('intval', (array) ($_POST['networks'] ?? []));
        $selected = array_values(array_intersect($selected, $validNetworkIds));
        $defaultNetwork = post_int('default_network_id');
        $errors = [];

        if ($name === '') {
            $errors[] = t('name_required');
        }

        if ($group !== '' && !is_guid($group)) {
            $errors[] = t('invalid_group_id');
        }

        if ($selected === []) {
            $errors[] = t('profile_needs_network');
        }

        if (!in_array($defaultNetwork, $selected, true)) {
            $defaultNetwork = $selected[0] ?? 0;
        }

        if ($errors !== []) {
            flash('error', implode(' ', $errors));
            redirect('admin/profiles.php?edit=' . ($id ?: 'new'));
        }

        $isDefault = isset($_POST['is_default']) ? 1 : 0;
        $values = [
            $name,
            post_str('description', 255) ?: null,
            $group !== '' ? $group : null,
            post_int('priority'),
            $isDefault,
            $defaultNetwork,
            max(1, min(50, post_int('max_devices'))),
        ];

        $pdo = db();
        $pdo->beginTransaction();

        try {
            if ($isDefault === 1) {
                db_exec('UPDATE profiles SET is_default = 0');
            }

            if ($id > 0) {
                $values[] = $id;
                db_exec(
                    'UPDATE profiles SET name = ?, description = ?, entra_group_id = ?, priority = ?, '
                    . 'is_default = ?, default_network_id = ?, max_devices = ? WHERE id = ?',
                    $values
                );
            } else {
                db_exec(
                    'INSERT INTO profiles (name, description, entra_group_id, priority, is_default, default_network_id, max_devices) '
                    . 'VALUES (?, ?, ?, ?, ?, ?, ?)',
                    $values
                );
                $id = (int) $pdo->lastInsertId();
            }

            db_exec('DELETE FROM profile_networks WHERE profile_id = ?', [$id]);

            foreach ($selected as $networkId) {
                db_exec('INSERT INTO profile_networks (profile_id, network_id) VALUES (?, ?)', [$id, $networkId]);
            }

            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }

        wg_bump_config_version();
        audit('profile_saved', $name . ' networks=' . implode(',', $selected));
        flash('success', t('saved'));
    }

    if ($action === 'delete' && $id > 0) {
        $profile = db_one('SELECT * FROM profiles WHERE id = ?', [$id]);

        if ($profile !== null && (int) $profile['is_default'] === 1) {
            flash('error', t('cannot_delete_default'));
        } elseif ($profile !== null) {
            db_exec('DELETE FROM profiles WHERE id = ?', [$id]);
            wg_bump_config_version();
            audit('profile_deleted', $profile['name']);
            flash('success', t('deleted'));
        }
    }

    redirect('admin/profiles.php');
}

$profiles = profiles_all();
$networkNames = array_column($networks, 'name', 'id');
$editParam = get_str('edit', 10);
$editing = null;
$editingNetworks = [];

if ($editParam === 'new') {
    $editing = [
        'id' => 0,
        'name' => '',
        'description' => '',
        'entra_group_id' => '',
        'priority' => 100,
        'is_default' => 0,
        'default_network_id' => 0,
        'max_devices' => 3,
    ];
} elseif ($editParam !== '') {
    $editing = db_one('SELECT * FROM profiles WHERE id = ?', [(int) $editParam]);

    if ($editing !== null) {
        $editingNetworks = profile_network_ids((int) $editing['id']);
    }
}

render_header(t('nav_profiles'));
?>
<div class="page-head">
    <h1><?= e(t('nav_profiles')) ?></h1>
    <a class="btn btn-primary" href="<?= e(url('admin/profiles.php?edit=new')) ?>"><?= e(t('new_profile')) ?></a>
</div>
<p class="muted"><?= e(t('profiles_intro')) ?></p>

<?php if ($editing !== null): ?>
    <section class="card">
        <h2><?= e($editing['id'] ? t('edit_profile') : t('new_profile')) ?></h2>
        <form method="post" class="form grid-form">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="save">
            <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
            <label><?= e(t('name')) ?><input type="text" name="name" maxlength="100" required value="<?= e($editing['name']) ?>"></label>
            <label><?= e(t('description')) ?><input type="text" name="description" maxlength="255" value="<?= e($editing['description']) ?>"></label>
            <label><?= e(t('entra_group_id')) ?>
                <input type="text" name="entra_group_id" maxlength="36" placeholder="00000000-0000-0000-0000-000000000000" value="<?= e($editing['entra_group_id']) ?>">
                <span class="hint"><?= e(t('entra_group_hint')) ?></span>
            </label>
            <label><?= e(t('priority')) ?>
                <input type="number" name="priority" value="<?= (int) $editing['priority'] ?>">
                <span class="hint"><?= e(t('priority_hint')) ?></span>
            </label>
            <fieldset class="full">
                <legend><?= e(t('allowed_networks')) ?></legend>
                <?php foreach ($networks as $network): ?>
                    <label class="check">
                        <input type="checkbox" name="networks[]" value="<?= (int) $network['id'] ?>" <?= in_array((int) $network['id'], $editingNetworks, true) ? 'checked' : '' ?>>
                        <?= e($network['name']) ?> <span class="muted small mono"><?= e($network['cidr']) ?></span>
                    </label>
                <?php endforeach; ?>
                <?php if ($networks === []): ?>
                    <p class="muted"><?= e(t('no_networks')) ?></p>
                <?php endif; ?>
            </fieldset>
            <label><?= e(t('default_network')) ?>
                <select name="default_network_id">
                    <?php foreach ($networks as $network): ?>
                        <option value="<?= (int) $network['id'] ?>" <?= (int) $network['id'] === (int) $editing['default_network_id'] ? 'selected' : '' ?>><?= e($network['name']) ?></option>
                    <?php endforeach; ?>
                </select>
                <span class="hint"><?= e(t('default_network_hint')) ?></span>
            </label>
            <label><?= e(t('max_devices')) ?><input type="number" name="max_devices" min="1" max="50" value="<?= (int) $editing['max_devices'] ?>"></label>
            <label class="check full"><input type="checkbox" name="is_default" value="1" <?= (int) $editing['is_default'] === 1 ? 'checked' : '' ?>> <?= e(t('default_profile')) ?></label>
            <div class="full">
                <button type="submit" class="btn btn-primary"><?= e(t('save')) ?></button>
                <a class="btn btn-ghost" href="<?= e(url('admin/profiles.php')) ?>"><?= e(t('cancel')) ?></a>
            </div>
        </form>
    </section>
<?php endif; ?>

<div class="card">
    <table class="table">
        <thead>
        <tr>
            <th><?= e(t('priority')) ?></th>
            <th><?= e(t('name')) ?></th>
            <th><?= e(t('entra_group_id')) ?></th>
            <th><?= e(t('networks')) ?></th>
            <th><?= e(t('max_devices')) ?></th>
            <th></th>
        </tr>
        </thead>
        <tbody>
        <?php foreach ($profiles as $profile): ?>
            <?php
            $names = [];

            foreach (profile_network_ids((int) $profile['id']) as $networkId) {
                $names[] = $networkNames[$networkId] ?? ('#' . $networkId);
            }
            ?>
            <tr>
                <td><?= (int) $profile['priority'] ?></td>
                <td>
                    <?= e($profile['name']) ?>
                    <?php if ((int) $profile['is_default'] === 1): ?>
                        <span class="badge"><?= e(t('default')) ?></span>
                    <?php endif; ?>
                    <div class="small muted"><?= e($profile['description']) ?></div>
                </td>
                <td class="mono small"><?= e($profile['entra_group_id'] ?: '–') ?></td>
                <td class="small"><?= e(implode(', ', $names) ?: '–') ?></td>
                <td><?= (int) $profile['max_devices'] ?></td>
                <td class="right nowrap">
                    <a class="btn btn-small btn-ghost" href="<?= e(url('admin/profiles.php?edit=' . (int) $profile['id'])) ?>"><?= e(t('edit')) ?></a>
                    <?php if ((int) $profile['is_default'] !== 1): ?>
                        <form method="post" class="inline" data-confirm="<?= e(t('confirm_delete')) ?>">
                            <?= csrf_field() ?>
                            <input type="hidden" name="action" value="delete">
                            <input type="hidden" name="id" value="<?= (int) $profile['id'] ?>">
                            <button type="submit" class="btn btn-small btn-danger"><?= e(t('delete')) ?></button>
                        </form>
                    <?php endif; ?>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>
<?php
render_footer();
