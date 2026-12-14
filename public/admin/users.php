<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

$admin = require_admin();

function load_target(int $id): array
{
    $target = db_one('SELECT * FROM users WHERE id = ?', [$id]);

    if ($target === null) {
        http_response_code(404);
        exit(t('not_found'));
    }

    return $target;
}

if (is_post()) {
    csrf_check();
    $action = post_str('action', 50);
    $id = post_int('id');

    if ($action === 'create_local') {
        $username = post_str('username', 100);
        $password = (string) ($_POST['password'] ?? '');
        $role = post_str('role') === 'admin' ? 'admin' : 'user';
        $profileId = post_int('profile_id') ?: null;
        $expiresAt = null;

        if (post_int('expiry_amount') > 0) {
            $expiresAt = expiry_from_duration(post_int('expiry_amount'), post_str('expiry_unit', 10));
        }

        // Without password sign-in the user signs in with a one-time code and registers a passkey.
        $passwordOptional = !password_login_allowed() && $password === '';

        if (!preg_match('/^[A-Za-z0-9._@-]{3,100}$/', $username)) {
            flash('error', t('invalid_username'));
        } elseif (!$passwordOptional && !password_is_strong_enough($password)) {
            flash('error', t('password_too_short'));
        } elseif (post_int('expiry_amount') > 0 && $expiresAt === null) {
            flash('error', t('invalid_expiry'));
        } elseif (post_str('email') !== '' && !filter_var(post_str('email'), FILTER_VALIDATE_EMAIL)) {
            flash('error', t('invalid_email'));
        } elseif (db_value("SELECT id FROM users WHERE auth_source = 'local' AND username = ?", [$username]) !== null) {
            flash('error', t('username_taken'));
        } else {
            db_exec(
                "INSERT INTO users (auth_source, username, display_name, email, password_hash, role, expires_at) "
                . "VALUES ('local', ?, ?, ?, ?, ?, ?)",
                [
                    $username,
                    post_str('display_name', 255) ?: $username,
                    post_str('email', 255) ?: null,
                    $passwordOptional ? null : hash_password($password),
                    $role,
                    $expiresAt,
                ]
            );
            $newId = (int) db()->lastInsertId();

            if ($profileId !== null) {
                user_set_profiles($newId, 'manual', [$profileId]);
            }

            audit('user_created', 'local ' . $username . ' role=' . $role . ($expiresAt !== null ? ' expires=' . $expiresAt : ''), $newId);
            flash('success', t('user_created'));
            redirect('admin/users.php?id=' . $newId);
        }

        redirect('admin/users.php');
    }

    if ($id > 0) {
        $target = load_target($id);
        $isSelf = (int) $target['id'] === (int) $admin['id'];

        // Never leave password-free sign-in without an administrator who has a passkey.
        $removesAdminPasskey = in_array($action, ['disable', 'delete', 'reset_mfa'], true)
            || ($action === 'set_role' && post_str('role') !== 'admin');

        if ($removesAdminPasskey && $target['role'] === 'admin' && would_lock_out_admins($id)) {
            flash('error', t('last_admin_passkey'));
            redirect('admin/users.php?id=' . $id);
        }

        switch ($action) {
            case 'disable':
                if (!$isSelf) {
                    $reason = post_str('reason', 255);
                    db_exec("UPDATE users SET status = 'disabled', disabled_reason = ? WHERE id = ?", [$reason ?: null, $id]);
                    wg_bump_config_version();
                    audit('user_disabled', $target['username'] . ($reason !== '' ? ': ' . $reason : ''), $id);
                    flash('success', t('user_disabled'));
                }
                break;

            case 'enable':
                db_exec("UPDATE users SET status = 'active', disabled_reason = NULL WHERE id = ?", [$id]);
                wg_bump_config_version();
                audit('user_enabled', $target['username'], $id);
                flash('success', t('user_enabled'));
                break;

            case 'delete':
                if (!$isSelf) {
                    db_exec('DELETE FROM users WHERE id = ?', [$id]);
                    wg_bump_config_version();
                    audit('user_deleted', $target['username'], $id);
                    flash('success', t('user_deleted'));
                    redirect('admin/users.php');
                }
                break;

            case 'set_expiry':
                if ($isSelf) {
                    break;
                }

                $mode = post_str('mode', 10);
                $expiresAt = null;

                if ($mode === 'duration') {
                    $expiresAt = expiry_from_duration(post_int('amount'), post_str('unit', 10));
                } elseif ($mode === 'date') {
                    $expiresAt = expiry_from_datetime(post_str('expires_at', 20));
                }

                if ($mode !== 'clear' && $expiresAt === null) {
                    flash('error', t('invalid_expiry'));
                    break;
                }

                user_set_expiry($id, $expiresAt);
                audit('user_expiry_set', $target['username'] . ' expires=' . ($expiresAt ?? 'never'), $id);
                flash('success', $expiresAt === null ? t('expiry_cleared') : t('expiry_saved', ['date' => format_datetime($expiresAt)]));
                break;

            case 'set_profiles':
                $validIds = array_map('intval', array_column(profiles_all(), 'id'));
                $selected = array_values(array_intersect(array_map('intval', (array) ($_POST['profiles'] ?? [])), $validIds));

                if (user_set_profiles($id, 'manual', $selected)) {
                    wg_bump_config_version();
                }

                audit('user_profiles_set', $target['username'] . ' manual=' . (implode(',', $selected) ?: 'none'), $id);
                flash('success', t('saved'));
                break;

            case 'set_role':
                if ($target['auth_source'] === 'local' && !$isSelf) {
                    $role = post_str('role') === 'admin' ? 'admin' : 'user';
                    db_exec('UPDATE users SET role = ? WHERE id = ?', [$role, $id]);
                    audit('user_role_set', $target['username'] . ' role=' . $role, $id);
                    flash('success', t('saved'));
                }
                break;

            case 'reset_password':
                $password = (string) ($_POST['password'] ?? '');

                if ($target['auth_source'] !== 'local') {
                    break;
                }

                if (!password_is_strong_enough($password)) {
                    flash('error', t('password_too_short'));
                } else {
                    db_exec('UPDATE users SET password_hash = ? WHERE id = ?', [hash_password($password), $id]);
                    user_revoke_sessions($id, $isSelf);
                    audit('password_reset', $target['username'], $id);
                    flash('success', t('password_changed'));
                }
                break;

            case 'reset_mfa':
                db_exec('UPDATE users SET totp_secret_enc = NULL, totp_enabled = 0, totp_last_step = NULL WHERE id = ?', [$id]);
                db_exec('DELETE FROM webauthn_credentials WHERE user_id = ?', [$id]);
                recovery_delete_all($id);
                user_revoke_sessions($id, $isSelf);
                audit('mfa_reset', $target['username'], $id);
                flash('success', t('mfa_reset_done'));
                break;

            case 'issue_recovery':
                if ($target['auth_source'] === 'local') {
                    $_SESSION['issued_recovery'] = ['id' => $id, 'code' => recovery_issue_temporary($id)];
                    audit('recovery_code_issued', $target['username'], $id);
                }
                break;

            case 'device_toggle':
                db_exec('UPDATE devices SET enabled = 1 - enabled WHERE id = ? AND user_id = ?', [post_int('device_id'), $id]);
                wg_bump_config_version();
                audit('device_toggled', 'device=' . post_int('device_id'), $id);
                break;

            case 'device_delete':
                $device = db_one('SELECT id FROM devices WHERE id = ? AND user_id = ?', [post_int('device_id'), $id]);

                if ($device !== null) {
                    device_delete((int) $device['id']);
                }
                break;
        }

        redirect('admin/users.php?id=' . $id);
    }

    redirect('admin/users.php');
}

$profiles = profiles_all();
$detailId = get_int('id');

if ($detailId > 0) {
    $target = load_target($detailId);
    $devices = db_all(
        'SELECT d.*, n.name AS network_name, p.name AS profile_name FROM devices d '
        . 'JOIN networks n ON n.id = d.network_id '
        . 'LEFT JOIN profiles p ON p.id = d.profile_id '
        . 'WHERE d.user_id = ? ORDER BY d.created_at',
        [$detailId]
    );
    $allowedMap = user_allowed_map($target);
    $profileSources = user_profile_sources($target);
    $passkeyCount = (int) db_value('SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?', [$detailId]);
    $recoveryCount = recovery_remaining($detailId);
    $issued = ($_SESSION['issued_recovery']['id'] ?? 0) === $detailId ? $_SESSION['issued_recovery']['code'] : null;
    unset($_SESSION['issued_recovery']);
    $isSelf = (int) $target['id'] === (int) $admin['id'];

    render_header($target['username']);
    ?>
    <div class="page-head">
        <h1><?= e($target['display_name'] ?: $target['username']) ?></h1>
        <a href="<?= e(url('admin/users.php')) ?>">← <?= e(t('back')) ?></a>
    </div>

    <div class="grid-2">
        <section class="card">
            <h2><?= e(t('account')) ?></h2>
            <dl class="kv">
                <dt><?= e(t('username')) ?></dt><dd><?= e($target['username']) ?></dd>
                <dt><?= e(t('account_type')) ?></dt><dd><?= e(auth_source_label($target['auth_source'])) ?></dd>
                <dt><?= e(t('role')) ?></dt><dd><?= e($target['role'] === 'admin' ? t('role_admin') : t('role_user')) ?></dd>
                <dt><?= e(t('status')) ?></dt>
                <dd>
                    <span class="badge <?= $target['status'] === 'active' ? 'badge-ok' : 'badge-warn' ?>">
                        <?= e($target['status'] === 'active' ? t('active') : t('disabled')) ?>
                    </span>
                    <?php if (!empty($target['disabled_reason'])): ?>
                        <span class="small muted"><?= e($target['disabled_reason']) ?></span>
                    <?php endif; ?>
                </dd>
                <dt><?= e(t('valid_until')) ?></dt>
                <dd>
                    <?php if (empty($target['expires_at'])): ?>
                        <?= e(t('no_time_limit')) ?>
                    <?php else: ?>
                        <?= e(format_datetime($target['expires_at'])) ?> <?= expiry_badge($target) ?>
                    <?php endif; ?>
                </dd>
                <dt><?= e(t('profiles')) ?></dt>
                <dd>
                    <?php foreach ($profiles as $profile): ?>
                        <?php $sources = $profileSources[(int) $profile['id']] ?? []; ?>
                        <?php if ($sources !== []): ?>
                            <div>
                                <?= e($profile['name']) ?>
                                <?php foreach (array_unique($sources) as $source): ?>
                                    <span class="badge"><?= e(t('profile_source_' . $source)) ?></span>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                    <?php endforeach; ?>
                </dd>
                <dt><?= e(t('mfa')) ?></dt>
                <dd><?= (int) $target['totp_enabled'] === 1 ? 'TOTP ' : '' ?><?= $passkeyCount > 0 ? e(t('passkeys')) . ' (' . $passkeyCount . ')' : '' ?><?= ((int) $target['totp_enabled'] === 0 && $passkeyCount === 0) ? '–' : '' ?></dd>
                <?php if ($target['auth_source'] === 'local'): ?>
                    <dt><?= e(t('recovery_codes')) ?></dt><dd><?= e($recoveryCount > 0 ? t('recovery_remaining', ['n' => $recoveryCount]) : t('recovery_none')) ?></dd>
                <?php endif; ?>
                <dt><?= e(t('last_login')) ?></dt><dd><?= e(format_datetime($target['last_login_at'])) ?></dd>
                <dt><?= e(t('created')) ?></dt><dd><?= e(format_datetime($target['created_at'])) ?></dd>
            </dl>
        </section>

        <section class="card">
            <h2><?= e(t('actions')) ?></h2>

            <fieldset class="expiry">
                <legend><?= e(t('manual_profiles')) ?></legend>
                <form method="post">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="set_profiles">
                    <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                    <?php foreach ($profiles as $profile): ?>
                        <?php
                        $sources = $profileSources[(int) $profile['id']] ?? [];
                        $isDefault = (int) $profile['is_default'] === 1;
                        ?>
                        <label class="check">
                            <input type="checkbox" name="profiles[]" value="<?= (int) $profile['id'] ?>"
                                <?= ($isDefault || in_array('manual', $sources, true)) ? 'checked' : '' ?>
                                <?= $isDefault ? 'disabled' : '' ?>>
                            <?= e($profile['name']) ?>
                            <?php if ($isDefault): ?>
                                <span class="muted small">(<?= e(t('profile_source_default')) ?>)</span>
                            <?php elseif (in_array('entra', $sources, true)): ?>
                                <span class="muted small">(<?= e(t('profile_source_entra')) ?>)</span>
                            <?php elseif (in_array('oidc', $sources, true)): ?>
                                <span class="muted small">(<?= e(t('profile_source_oidc')) ?>)</span>
                            <?php endif; ?>
                        </label>
                    <?php endforeach; ?>
                    <button type="submit" class="btn btn-small"><?= e(t('save')) ?></button>
                </form>
                <p class="hint"><?= e(t('manual_profiles_hint')) ?></p>
            </fieldset>

            <?php if ($target['auth_source'] === 'local' && !$isSelf): ?>
                <form method="post" class="form-inline">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="set_role">
                    <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                    <label><?= e(t('role')) ?>
                        <select name="role" data-autosubmit>
                            <option value="user" <?= $target['role'] === 'user' ? 'selected' : '' ?>><?= e(t('role_user')) ?></option>
                            <option value="admin" <?= $target['role'] === 'admin' ? 'selected' : '' ?>><?= e(t('role_admin')) ?></option>
                        </select>
                    </label>
                </form>
            <?php endif; ?>

            <?php if (!$isSelf): ?>
                <fieldset class="expiry">
                    <legend><?= e(t('valid_until')) ?></legend>
                    <form method="post" class="form-inline">
                        <?= csrf_field() ?>
                        <input type="hidden" name="action" value="set_expiry">
                        <input type="hidden" name="mode" value="duration">
                        <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                        <label><?= e(t('valid_for')) ?>
                            <input type="number" name="amount" min="1" max="3650" value="7" required class="input-short">
                        </label>
                        <select name="unit">
                            <option value="days"><?= e(t('unit_days')) ?></option>
                            <option value="hours"><?= e(t('unit_hours')) ?></option>
                        </select>
                        <button type="submit" class="btn"><?= e(t('set')) ?></button>
                    </form>
                    <form method="post" class="form-inline">
                        <?= csrf_field() ?>
                        <input type="hidden" name="action" value="set_expiry">
                        <input type="hidden" name="mode" value="date">
                        <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                        <label><?= e(t('valid_to_date')) ?>
                            <input type="datetime-local" name="expires_at" required
                                   value="<?= e(!empty($target['expires_at']) ? date('Y-m-d\TH:i', strtotime($target['expires_at'])) : '') ?>">
                        </label>
                        <button type="submit" class="btn"><?= e(t('set')) ?></button>
                    </form>
                    <?php if (!empty($target['expires_at'])): ?>
                        <form method="post">
                            <?= csrf_field() ?>
                            <input type="hidden" name="action" value="set_expiry">
                            <input type="hidden" name="mode" value="clear">
                            <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                            <button type="submit" class="btn btn-ghost"><?= e(t('remove_time_limit')) ?></button>
                        </form>
                    <?php endif; ?>
                    <p class="hint"><?= e(t('expiry_hint')) ?></p>
                </fieldset>

                <?php if ($target['status'] === 'active'): ?>
                    <form method="post" class="form-inline" data-confirm="<?= e(t('confirm_disable_user')) ?>">
                        <?= csrf_field() ?>
                        <input type="hidden" name="action" value="disable">
                        <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                        <input type="text" name="reason" maxlength="255" placeholder="<?= e(t('reason_optional')) ?>">
                        <button type="submit" class="btn btn-warn"><?= e(t('disable_user')) ?></button>
                    </form>
                <?php else: ?>
                    <form method="post" class="form-inline">
                        <?= csrf_field() ?>
                        <input type="hidden" name="action" value="enable">
                        <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                        <button type="submit" class="btn"><?= e(t('enable_user')) ?></button>
                    </form>
                <?php endif; ?>
            <?php endif; ?>

            <?php if ($target['auth_source'] === 'local'): ?>
                <?php if ($issued !== null): ?>
                    <div class="alert alert-success">
                        <?= e(t('recovery_issued', ['hours' => RECOVERY_ADMIN_HOURS])) ?>
                        <pre class="config" id="issued-code"><?= e($issued) ?></pre>
                        <button type="button" class="btn btn-small" data-copy="#issued-code" data-copied="<?= e(t('copied')) ?>"><?= e(t('copy')) ?></button>
                    </div>
                <?php endif; ?>
                <form method="post" data-confirm="<?= e(t('confirm_issue_recovery')) ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="issue_recovery">
                    <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                    <button type="submit" class="btn btn-ghost"><?= e(t('issue_recovery')) ?></button>
                </form>
                <p class="hint"><?= e(t('issue_recovery_hint', ['url' => url('login_recovery.php')])) ?></p>
                <?php if (password_login_allowed()): ?>
                <form method="post" class="form-inline">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="reset_password">
                    <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                    <input type="password" name="password" minlength="12" placeholder="<?= e(t('new_password')) ?>" autocomplete="new-password" required>
                    <button type="submit" class="btn btn-ghost"><?= e(t('reset_password')) ?></button>
                </form>
                <?php endif; ?>
                <form method="post" data-confirm="<?= e(t('confirm_reset_mfa')) ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="reset_mfa">
                    <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                    <button type="submit" class="btn btn-ghost"><?= e(t('reset_mfa')) ?></button>
                </form>
            <?php endif; ?>

            <?php if (!$isSelf): ?>
                <form method="post" data-confirm="<?= e(t('confirm_delete_user')) ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="delete">
                    <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                    <button type="submit" class="btn btn-danger"><?= e(t('delete_user')) ?></button>
                </form>
            <?php endif; ?>
        </section>
    </div>

    <section class="card">
        <h2><?= e(t('devices')) ?></h2>
        <?php if ($devices === []): ?>
            <p class="muted"><?= e(t('no_devices_admin')) ?></p>
        <?php else: ?>
            <table class="table">
                <thead>
                <tr>
                    <th><?= e(t('name')) ?></th>
                    <th><?= e(t('profile')) ?></th>
                    <th><?= e(t('network')) ?></th>
                    <th>IP</th>
                    <th><?= e(t('last_handshake')) ?></th>
                    <th><?= e(t('traffic')) ?></th>
                    <th><?= e(t('status')) ?></th>
                    <th></th>
                </tr>
                </thead>
                <tbody>
                <?php foreach ($devices as $device): ?>
                    <tr>
                        <td><?= e($device['name']) ?></td>
                        <td><?= e($device['profile_name'] ?? '–') ?></td>
                        <td>
                            <?= e($device['network_name']) ?>
                            <?php if (!device_allowed($device, $allowedMap)): ?>
                                <br><span class="badge badge-warn"><?= e(t('network_no_longer_allowed')) ?></span>
                            <?php endif; ?>
                        </td>
                        <td class="mono"><?= e($device['ip_address']) ?></td>
                        <td><?= e(time_ago($device['last_handshake_at'])) ?><br><span class="small muted"><?= e($device['last_endpoint']) ?></span></td>
                        <td class="small">↓ <?= e(format_bytes((int) $device['rx_bytes'])) ?> ↑ <?= e(format_bytes((int) $device['tx_bytes'])) ?></td>
                        <td>
                            <?php if ((int) $device['enabled'] === 0): ?>
                                <span class="badge badge-warn"><?= e(t('disabled')) ?></span>
                            <?php elseif (account_block_reason($target) !== null): ?>
                                <span class="badge badge-warn" title="<?= e(t('tunnel_off_user_hint')) ?>"><?= e(t('tunnel_off_user')) ?></span>
                            <?php elseif (!device_allowed($device, $allowedMap)): ?>
                                <span class="badge badge-warn"><?= e(t('tunnel_off')) ?></span>
                            <?php else: ?>
                                <span class="badge badge-ok"><?= e(t('active')) ?></span>
                            <?php endif; ?>
                        </td>
                        <td class="right nowrap">
                            <form method="post" class="inline">
                                <?= csrf_field() ?>
                                <input type="hidden" name="action" value="device_toggle">
                                <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                                <input type="hidden" name="device_id" value="<?= (int) $device['id'] ?>">
                                <button type="submit" class="btn btn-small btn-ghost"><?= e((int) $device['enabled'] === 1 ? t('disable') : t('enable')) ?></button>
                            </form>
                            <form method="post" class="inline" data-confirm="<?= e(t('confirm_device_delete')) ?>">
                                <?= csrf_field() ?>
                                <input type="hidden" name="action" value="device_delete">
                                <input type="hidden" name="id" value="<?= (int) $target['id'] ?>">
                                <input type="hidden" name="device_id" value="<?= (int) $device['id'] ?>">
                                <button type="submit" class="btn btn-small btn-danger"><?= e(t('delete')) ?></button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>
    </section>
    <?php
    render_footer();
    exit;
}

$search = get_str('q', 100);
$params = [];
$where = '';

if ($search !== '') {
    $where = 'WHERE u.username LIKE ? OR u.display_name LIKE ? OR u.email LIKE ?';
    $like = '%' . $search . '%';
    $params = [$like, $like, $like];
}

$users = db_all(
    'SELECT u.*, (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id) AS device_count, '
    . '(SELECT MAX(d.last_handshake_at) FROM devices d WHERE d.user_id = u.id) AS last_handshake '
    . 'FROM users u ' . $where . ' ORDER BY u.display_name, u.username LIMIT 500',
    $params
);

render_header(t('nav_users'));
?>
<div class="page-head">
    <h1><?= e(t('nav_users')) ?></h1>
    <button type="button" class="btn btn-primary" data-toggle="#new-user"><?= e(t('new_local_user')) ?></button>
</div>

<section class="card hidden" id="new-user">
    <h2><?= e(t('new_local_user')) ?></h2>
    <form method="post" class="form grid-form">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="create_local">
        <label><?= e(t('username')) ?><input type="text" name="username" required maxlength="100"></label>
        <label><?= e(t('name')) ?><input type="text" name="display_name" maxlength="255"></label>
        <label><?= e(t('email')) ?><input type="email" name="email" maxlength="255"></label>
        <?php if (password_login_allowed()): ?>
            <label><?= e(t('password')) ?><input type="password" name="password" required minlength="12" autocomplete="new-password"></label>
        <?php else: ?>
            <p class="hint full"><?= e(t('create_without_password_hint')) ?></p>
        <?php endif; ?>
        <label><?= e(t('role')) ?>
            <select name="role">
                <option value="user"><?= e(t('role_user')) ?></option>
                <option value="admin"><?= e(t('role_admin')) ?></option>
            </select>
        </label>
        <label><?= e(t('extra_profile')) ?>
            <select name="profile_id">
                <option value=""><?= e(t('only_default_profile')) ?></option>
                <?php foreach ($profiles as $profile): ?>
                    <option value="<?= (int) $profile['id'] ?>"><?= e($profile['name']) ?></option>
                <?php endforeach; ?>
            </select>
        </label>
        <div class="field-group">
            <label><?= e(t('valid_for')) ?>
                <input type="number" name="expiry_amount" min="1" max="3650" placeholder="<?= e(t('no_time_limit')) ?>">
            </label>
            <label>&nbsp;
                <select name="expiry_unit">
                    <option value="days"><?= e(t('unit_days')) ?></option>
                    <option value="hours"><?= e(t('unit_hours')) ?></option>
                </select>
            </label>
        </div>
        <div><button type="submit" class="btn btn-primary"><?= e(t('create')) ?></button></div>
    </form>
</section>

<form method="get" class="form-inline search">
    <input type="search" name="q" value="<?= e($search) ?>" placeholder="<?= e(t('search')) ?>">
    <button type="submit" class="btn btn-ghost"><?= e(t('search')) ?></button>
</form>

<div class="card">
    <table class="table">
        <thead>
        <tr>
            <th><?= e(t('name')) ?></th>
            <th><?= e(t('account_type')) ?></th>
            <th><?= e(t('role')) ?></th>
            <th><?= e(t('devices')) ?></th>
            <th><?= e(t('last_handshake')) ?></th>
            <th><?= e(t('status')) ?></th>
        </tr>
        </thead>
        <tbody>
        <?php foreach ($users as $row): ?>
            <tr>
                <td>
                    <a href="<?= e(url('admin/users.php?id=' . (int) $row['id'])) ?>"><?= e($row['display_name'] ?: $row['username']) ?></a>
                    <div class="small muted"><?= e($row['username']) ?></div>
                </td>
                <td><?= e($row['auth_source'] === 'entra' ? 'M365' : auth_source_label($row['auth_source'])) ?></td>
                <td><?= e($row['role'] === 'admin' ? t('role_admin') : t('role_user')) ?></td>
                <td><?= (int) $row['device_count'] ?></td>
                <td><?= e(time_ago($row['last_handshake'])) ?></td>
                <td>
                    <?php if ($row['status'] !== 'active'): ?>
                        <span class="badge badge-warn"><?= e(t('disabled')) ?></span>
                    <?php elseif (user_is_expired($row)): ?>
                        <?= expiry_badge($row) ?>
                    <?php else: ?>
                        <span class="badge badge-ok"><?= e(t('active')) ?></span>
                        <?= expiry_badge($row) ?>
                    <?php endif; ?>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>
<?php
render_footer();
