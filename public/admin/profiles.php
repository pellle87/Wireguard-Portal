<?php
declare(strict_types=1);

/*
 * Access profiles: each profile points to one network. Members are added
 * per profile, either as individual users or as Entra groups. The default
 * profile applies to all users.
 */

require dirname(__DIR__, 2) . '/src/bootstrap.php';

$admin = require_admin();
$networks = networks_all();

function profile_redirect(int $id, string $anchor = ''): never
{
    redirect('admin/profiles.php?edit=' . ($id > 0 ? $id : 'new') . ($anchor !== '' ? '#' . $anchor : ''));
}

if (is_post()) {
    csrf_check();
    $action = post_str('action', 20);
    $id = post_int('id');
    $profile = $id > 0 ? db_one('SELECT * FROM profiles WHERE id = ?', [$id]) : null;

    if ($id > 0 && $profile === null) {
        redirect('admin/profiles.php');
    }

    if ($action === 'save') {
        $name = post_str('name', 100);
        $networkId = post_int('network_id');
        $validNetworkIds = array_map('intval', array_column($networks, 'id'));
        $errors = [];

        if ($name === '') {
            $errors[] = t('name_required');
        }

        if (!in_array($networkId, $validNetworkIds, true)) {
            $errors[] = t('profile_needs_network');
        }

        if ($errors !== []) {
            flash('error', implode(' ', $errors));
            profile_redirect($id);
        }

        $isDefault = isset($_POST['is_default']) ? 1 : 0;
        $values = [
            $name,
            post_str('description', 255) ?: null,
            post_int('priority'),
            $isDefault,
            $networkId,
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
                    'UPDATE profiles SET name = ?, description = ?, priority = ?, is_default = ?, '
                    . 'default_network_id = ?, max_devices = ? WHERE id = ?',
                    $values
                );
            } else {
                db_exec(
                    'INSERT INTO profiles (name, description, priority, is_default, default_network_id, max_devices) '
                    . 'VALUES (?, ?, ?, ?, ?, ?)',
                    $values
                );
                $id = (int) $pdo->lastInsertId();
            }

            // A profile gives access to exactly one network.
            db_exec('DELETE FROM profile_networks WHERE profile_id = ?', [$id]);
            db_exec('INSERT INTO profile_networks (profile_id, network_id) VALUES (?, ?)', [$id, $networkId]);

            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }

        wg_bump_config_version();
        audit('profile_saved', $name . ' network=' . $networkId);
        flash('success', t('saved'));
        profile_redirect($id);
    }

    if ($action === 'delete' && $profile !== null) {
        if ((int) $profile['is_default'] === 1) {
            flash('error', t('cannot_delete_default'));
        } else {
            db_exec('DELETE FROM profiles WHERE id = ?', [$id]);
            wg_bump_config_version();
            audit('profile_deleted', $profile['name']);
            flash('success', t('deleted'));
        }

        redirect('admin/profiles.php');
    }

    if ($action === 'add_group' && $profile !== null) {
        $groupId = strtolower(post_str('group_id', 36));

        if (!is_guid($groupId)) {
            flash('error', t('invalid_group_id'));
            profile_redirect($id, 'members');
        }

        $groupName = post_str('group_name', 255) ?: entra_group_name($groupId);
        db_exec(
            'INSERT INTO profile_groups (profile_id, entra_group_id, name) VALUES (?, ?, ?) '
            . 'ON DUPLICATE KEY UPDATE name = COALESCE(VALUES(name), name)',
            [$id, $groupId, $groupName]
        );
        audit('profile_group_added', $profile['name'] . ' group=' . $groupId . ($groupName !== null ? ' (' . $groupName . ')' : ''));
        flash('success', t('group_added_sync'));
        profile_redirect($id, 'members');
    }

    if ($action === 'remove_group' && $profile !== null) {
        $groupId = strtolower(post_str('group_id', 36));
        db_exec('DELETE FROM profile_groups WHERE profile_id = ? AND entra_group_id = ?', [$id, $groupId]);

        // Without any linked group, nobody holds the profile through Entra any
        // more. With other groups left, the next sync recalculates membership.
        if (profile_groups($id) === []) {
            db_exec("DELETE FROM user_profiles WHERE profile_id = ? AND source = 'entra'", [$id]);
        }

        wg_bump_config_version();
        audit('profile_group_removed', $profile['name'] . ' group=' . $groupId);
        flash('success', t('group_removed'));
        profile_redirect($id, 'members');
    }

    if ($action === 'add_oidc_group' && $profile !== null) {
        $groupName = post_str('group_name', 191);

        if ($groupName === '') {
            flash('error', t('invalid_group_name'));
            profile_redirect($id, 'members');
        }

        db_exec('INSERT IGNORE INTO profile_oidc_groups (profile_id, group_name) VALUES (?, ?)', [$id, $groupName]);
        audit('profile_group_added', $profile['name'] . ' oidc group=' . $groupName);
        flash('success', t('oidc_group_added'));
        profile_redirect($id, 'members');
    }

    if ($action === 'remove_oidc_group' && $profile !== null) {
        $groupName = post_str('group_name', 191);
        db_exec('DELETE FROM profile_oidc_groups WHERE profile_id = ? AND group_name = ?', [$id, $groupName]);

        // Without any linked group nobody holds the profile through the provider any more.
        if (profile_oidc_groups($id) === []) {
            db_exec("DELETE FROM user_profiles WHERE profile_id = ? AND source = 'oidc'", [$id]);
        }

        wg_bump_config_version();
        audit('profile_group_removed', $profile['name'] . ' oidc group=' . $groupName);
        flash('success', t('group_removed'));
        profile_redirect($id, 'members');
    }

    if ($action === 'add_user' && $profile !== null) {
        // The suggestion list fills in the user id; a typed username works too.
        $userId = post_int('user_id');
        $username = post_str('username', 255);
        $user = $userId > 0
            ? db_one('SELECT * FROM users WHERE id = ?', [$userId])
            : db_one('SELECT * FROM users WHERE username = ? ORDER BY id LIMIT 1', [$username]);

        if ($user === null) {
            flash('error', t('user_not_found'));
            profile_redirect($id, 'members');
        }

        db_exec("INSERT IGNORE INTO user_profiles (user_id, profile_id, source) VALUES (?, ?, 'manual')", [$user['id'], $id]);
        wg_bump_config_version();
        audit('profile_user_added', $profile['name'] . ' user=' . $user['username'], (int) $user['id']);
        flash('success', t('user_added_to_profile', ['name' => $user['display_name'] ?: $user['username']]));
        profile_redirect($id, 'members');
    }

    if ($action === 'remove_user' && $profile !== null) {
        $userId = post_int('user_id');
        $removed = db_exec("DELETE FROM user_profiles WHERE user_id = ? AND profile_id = ? AND source = 'manual'", [$userId, $id]);

        if ($removed > 0) {
            wg_bump_config_version();
            audit('profile_user_removed', $profile['name'] . ' user=' . $userId, $userId);
            flash('success', t('user_removed_from_profile'));
        }

        profile_redirect($id, 'members');
    }

    redirect('admin/profiles.php');
}

$profiles = profiles_all();
$networkNames = array_column($networks, 'name', 'id');
$editParam = get_str('edit', 10);
$editing = null;
$editingNetwork = 0;

if ($editParam === 'new') {
    $editing = [
        'id' => 0,
        'name' => '',
        'description' => '',
        'priority' => 100,
        'is_default' => 0,
        'default_network_id' => 0,
        'max_devices' => 3,
    ];
} elseif ($editParam !== '') {
    $editing = db_one('SELECT * FROM profiles WHERE id = ?', [(int) $editParam]);
}

if ($editing !== null && (int) $editing['id'] > 0) {
    $editingNetworks = profile_network_ids((int) $editing['id']);
    $editingNetwork = (int) ($editingNetworks[0] ?? 0);

    if (in_array((int) $editing['default_network_id'], $editingNetworks, true)) {
        $editingNetwork = (int) $editing['default_network_id'];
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
        <h2><?= e($editing['id'] ? t('edit_profile') . ': ' . $editing['name'] : t('new_profile')) ?></h2>
        <?php if ($networks === []): ?>
            <p class="muted"><?= e(t('no_networks')) ?></p>
        <?php else: ?>
            <form method="post" class="form grid-form">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="save">
                <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                <label><?= e(t('name')) ?><input type="text" name="name" maxlength="100" required value="<?= e($editing['name']) ?>"></label>
                <label><?= e(t('description')) ?><input type="text" name="description" maxlength="255" value="<?= e($editing['description']) ?>"></label>
                <label><?= e(t('network')) ?>
                    <select name="network_id" required>
                        <?php foreach ($networks as $network): ?>
                            <option value="<?= (int) $network['id'] ?>" <?= (int) $network['id'] === $editingNetwork ? 'selected' : '' ?>>
                                <?= e($network['name'] . ' (' . $network['cidr'] . ')') ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                    <span class="hint"><?= e(t('profile_network_hint')) ?></span>
                </label>
                <label><?= e(t('max_devices')) ?><input type="number" name="max_devices" min="1" max="50" value="<?= (int) $editing['max_devices'] ?>"></label>
                <label><?= e(t('priority')) ?>
                    <input type="number" name="priority" value="<?= (int) $editing['priority'] ?>">
                    <span class="hint"><?= e(t('priority_hint')) ?></span>
                </label>
                <label class="check full"><input type="checkbox" name="is_default" value="1" <?= (int) $editing['is_default'] === 1 ? 'checked' : '' ?>> <?= e(t('default_profile')) ?></label>
                <div class="full">
                    <button type="submit" class="btn btn-primary"><?= e(t('save')) ?></button>
                    <a class="btn btn-ghost" href="<?= e(url('admin/profiles.php')) ?>"><?= e(t('cancel')) ?></a>
                </div>
            </form>
        <?php endif; ?>
    </section>

    <?php if ((int) $editing['id'] > 0): ?>
        <section class="card" id="members">
            <h2><?= e(t('members')) ?></h2>

            <?php if ((int) $editing['is_default'] === 1): ?>
                <p class="muted"><?= e(t('default_profile_members')) ?></p>
            <?php else: ?>
                <?php
                $groups = profile_groups((int) $editing['id']);
                $oidcGroups = profile_oidc_groups((int) $editing['id']);
                // Both providers are always shown, so groups can be linked
                // before the provider is configured.
                $showEntra = true;
                $showOidc = true;
                $members = profile_members((int) $editing['id']);
                $memberIds = array_map('intval', array_column($members, 'id'));
                $candidates = db_all('SELECT id, username, display_name, email, auth_source FROM users ORDER BY display_name, username');
                $userSuggestions = [];

                foreach ($candidates as $candidate) {
                    if (!in_array((int) $candidate['id'], $memberIds, true)) {
                        $userSuggestions[] = [
                            'value' => (string) $candidate['id'],
                            'label' => $candidate['display_name'] ?: $candidate['username'],
                            'detail' => $candidate['username'] . ' · ' . auth_source_label($candidate['auth_source'])
                                . (!empty($candidate['email']) && $candidate['email'] !== $candidate['username'] ? ' · ' . $candidate['email'] : ''),
                        ];
                    }
                }

                $groupSuggestions = [];

                foreach (oidc_seen_groups() as $seenGroup) {
                    if (!in_array(mb_strtolower($seenGroup), array_map('mb_strtolower', $oidcGroups), true)) {
                        $groupSuggestions[] = ['value' => $seenGroup, 'label' => $seenGroup];
                    }
                }
                ?>
                <div class="grid-2">
                    <div>
                        <?php if ($showOidc): ?>
                            <h3><?= e(t('oidc_groups', ['provider' => oidc_enabled() ? oidc_label() : 'OIDC'])) ?></h3>
                            <?php if (!oidc_enabled()): ?>
                                <p class="small muted">
                                    <?= e(t('provider_not_configured', ['provider' => 'OpenID Connect'])) ?>
                                    <a href="<?= e(url('admin/settings.php#oidc')) ?>"><?= e(t('nav_settings')) ?></a>
                                </p>
                            <?php endif; ?>
                            <?php if ($oidcGroups === []): ?>
                                <p class="muted small"><?= e(t('no_groups')) ?></p>
                            <?php else: ?>
                                <table class="table">
                                    <tbody>
                                    <?php foreach ($oidcGroups as $groupName): ?>
                                        <tr>
                                            <td class="mono"><?= e($groupName) ?></td>
                                            <td class="right">
                                                <form method="post" data-confirm="<?= e(t('confirm_remove_group')) ?>">
                                                    <?= csrf_field() ?>
                                                    <input type="hidden" name="action" value="remove_oidc_group">
                                                    <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                                                    <input type="hidden" name="group_name" value="<?= e($groupName) ?>">
                                                    <button type="submit" class="btn btn-small btn-danger"><?= e(t('remove')) ?></button>
                                                </form>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                    </tbody>
                                </table>
                            <?php endif; ?>
                            <form method="post" class="form-inline">
                                <?= csrf_field() ?>
                                <input type="hidden" name="action" value="add_oidc_group">
                                <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                                <label class="autocomplete-wrap"><?= e(t('group_name')) ?>
                                    <input type="text" name="group_name" maxlength="191" required placeholder="vpn-management"
                                           autocomplete="off" data-autocomplete="<?= e((string) json_encode($groupSuggestions)) ?>">
                                </label>
                                <button type="submit" class="btn"><?= e(t('add')) ?></button>
                            </form>
                            <p class="hint"><?= e(t('oidc_group_members_hint')) ?></p>
                        <?php endif; ?>

                        <?php if ($showEntra): ?>
                        <h3><?= e(t('entra_groups')) ?></h3>
                        <?php if (!entra_enabled()): ?>
                            <p class="small muted">
                                <?= e(t('provider_not_configured', ['provider' => 'Microsoft 365'])) ?>
                                <a href="<?= e(url('admin/settings.php#entra')) ?>"><?= e(t('nav_settings')) ?></a>
                            </p>
                        <?php endif; ?>
                        <?php if ($groups === []): ?>
                            <p class="muted small"><?= e(t('no_groups')) ?></p>
                        <?php else: ?>
                            <table class="table">
                                <tbody>
                                <?php foreach ($groups as $group): ?>
                                    <tr>
                                        <td>
                                            <?= e($group['name'] ?: t('unknown_group')) ?>
                                            <div class="mono small muted"><?= e($group['entra_group_id']) ?></div>
                                        </td>
                                        <td class="right">
                                            <form method="post" data-confirm="<?= e(t('confirm_remove_group')) ?>">
                                                <?= csrf_field() ?>
                                                <input type="hidden" name="action" value="remove_group">
                                                <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                                                <input type="hidden" name="group_id" value="<?= e($group['entra_group_id']) ?>">
                                                <button type="submit" class="btn btn-small btn-danger"><?= e(t('remove')) ?></button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                                </tbody>
                            </table>
                        <?php endif; ?>
                        <form method="post" class="form-inline">
                            <?= csrf_field() ?>
                            <input type="hidden" name="action" value="add_group">
                            <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                            <label><?= e(t('entra_group_id')) ?>
                                <input type="text" name="group_id" maxlength="36" required placeholder="00000000-0000-0000-0000-000000000000" size="38">
                            </label>
                            <label><?= e(t('group_name_optional')) ?>
                                <input type="text" name="group_name" maxlength="255" placeholder="<?= e(t('group_name_placeholder')) ?>">
                            </label>
                            <button type="submit" class="btn"><?= e(t('add')) ?></button>
                        </form>
                        <p class="hint"><?= e(t('entra_group_members_hint')) ?></p>
                        <?php endif; ?>
                    </div>

                    <div>
                        <h3><?= e(t('users')) ?></h3>
                        <?php if ($members === []): ?>
                            <p class="muted small"><?= e(t('no_members')) ?></p>
                        <?php else: ?>
                            <table class="table">
                                <tbody>
                                <?php foreach ($members as $member): ?>
                                    <?php $sources = explode(',', (string) $member['sources']); ?>
                                    <tr>
                                        <td>
                                            <a href="<?= e(url('admin/users.php?id=' . (int) $member['id'])) ?>"><?= e($member['display_name'] ?: $member['username']) ?></a>
                                            <div class="small muted"><?= e($member['username']) ?></div>
                                        </td>
                                        <td>
                                            <?php foreach (array_unique($sources) as $source): ?>
                                                <span class="badge"><?= e(t('profile_source_' . $source)) ?></span>
                                            <?php endforeach; ?>
                                        </td>
                                        <td class="right">
                                            <?php if (in_array('manual', $sources, true)): ?>
                                                <form method="post">
                                                    <?= csrf_field() ?>
                                                    <input type="hidden" name="action" value="remove_user">
                                                    <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                                                    <input type="hidden" name="user_id" value="<?= (int) $member['id'] ?>">
                                                    <button type="submit" class="btn btn-small btn-danger"><?= e(t('remove')) ?></button>
                                                </form>
                                            <?php endif; ?>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                                </tbody>
                            </table>
                        <?php endif; ?>
                        <form method="post" class="form-inline">
                            <?= csrf_field() ?>
                            <input type="hidden" name="action" value="add_user">
                            <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                            <input type="hidden" name="user_id" id="add-user-id" value="">
                            <label class="autocomplete-wrap"><?= e(t('user')) ?>
                                <input type="text" name="username" required autocomplete="off" placeholder="<?= e(t('search_user')) ?>"
                                       data-bwignore data-1p-ignore data-lpignore="true"
                                       data-autocomplete="<?= e((string) json_encode($userSuggestions)) ?>" data-target="#add-user-id">
                            </label>
                            <button type="submit" class="btn"><?= e(t('add')) ?></button>
                        </form>
                        <p class="hint"><?= e(t('add_user_hint')) ?></p>
                    </div>
                </div>
            <?php endif; ?>
        </section>

        <?php if ((int) $editing['is_default'] !== 1): ?>
            <form method="post" data-confirm="<?= e(t('confirm_delete')) ?>">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="delete">
                <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                <button type="submit" class="btn btn-danger"><?= e(t('delete_profile')) ?></button>
            </form>
        <?php endif; ?>
    <?php endif; ?>
<?php endif; ?>

<div class="card">
    <table class="table">
        <thead>
        <tr>
            <th><?= e(t('priority')) ?></th>
            <th><?= e(t('name')) ?></th>
            <th><?= e(t('network')) ?></th>
            <th><?= e(t('members')) ?></th>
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

            $groupCount = count(profile_groups((int) $profile['id'])) + count(profile_oidc_groups((int) $profile['id']));
            $userCount = (int) db_value('SELECT COUNT(DISTINCT user_id) FROM user_profiles WHERE profile_id = ?', [$profile['id']]);
            ?>
            <tr>
                <td><?= (int) $profile['priority'] ?></td>
                <td>
                    <a href="<?= e(url('admin/profiles.php?edit=' . (int) $profile['id'])) ?>"><?= e($profile['name']) ?></a>
                    <div class="small muted"><?= e($profile['description']) ?></div>
                </td>
                <td><?= e(implode(', ', $names) ?: '–') ?></td>
                <td class="small">
                    <?php if ((int) $profile['is_default'] === 1): ?>
                        <span class="badge"><?= e(t('profile_source_default')) ?></span>
                    <?php else: ?>
                        <?= e(t('member_counts', ['users' => $userCount, 'groups' => $groupCount])) ?>
                    <?php endif; ?>
                </td>
                <td><?= (int) $profile['max_devices'] ?></td>
                <td class="right nowrap">
                    <a class="btn btn-small btn-ghost" href="<?= e(url('admin/profiles.php?edit=' . (int) $profile['id'])) ?>"><?= e(t('edit')) ?></a>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>
<?php
render_footer();
