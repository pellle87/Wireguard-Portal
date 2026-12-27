<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

$admin = require_admin();

/**
 * Validates the network form. Returns [values, errors].
 */
function network_form_values(int $id): array
{
    $errors = [];
    $name = post_str('name', 100);
    $cidrInput = post_str('cidr', 18);
    $cidr = ipv4_cidr_normalize($cidrInput);
    $serverIp = post_str('server_ip', 15);
    $tunnel = post_str('tunnel', 10);
    $allowed = $tunnel === 'full' ? '0.0.0.0/0, ::/0' : normalize_cidr_list(post_str('allowed_ips', 2000));
    $dns = normalize_ip_list(post_str('dns', 255));

    if ($name === '') {
        $errors[] = t('name_required');
    }

    $parsed = $cidr !== null ? ipv4_cidr_parse($cidr) : null;

    if ($parsed === null || $parsed[1] < 16 || $parsed[1] > 30) {
        $errors[] = t('invalid_network');
    } else {
        $serverLong = ip2long($serverIp);

        if ($serverLong === false || $serverLong < $parsed[2] || $serverLong > $parsed[3]) {
            $errors[] = t('invalid_server_ip');
        }

        foreach (networks_all() as $other) {
            if ((int) $other['id'] !== $id && ipv4_cidrs_overlap($cidr, $other['cidr'])) {
                $errors[] = t('network_overlap', ['name' => $other['name']]);
            }
        }
    }

    if ($allowed === null) {
        $errors[] = t('invalid_cidr');
    }

    if ($dns === null) {
        $errors[] = t('invalid_dns');
    }

    // WireGuard server: an existing interface, or "new" for its own server.
    $interfaceChoice = post_str('interface', 10);
    $interfaceId = $interfaceChoice === 'new' ? 0 : (int) $interfaceChoice;

    if ($interfaceId > 0 && wg_interface_get($interfaceId) === null) {
        $errors[] = t('invalid_interface');
    }

    // Port of a new server: chosen by the admin, or the next free one.
    $newPort = null;

    if ($interfaceId === 0 && post_str('new_port', 5) !== '') {
        $newPort = post_int('new_port');

        if ($newPort < 1 || $newPort > 65535 || wg_port_taken($newPort)) {
            $errors[] = t('invalid_listen_port');
        }
    }

    if ($id > 0) {
        $existing = network_get($id);
        $deviceCount = (int) db_value('SELECT COUNT(*) FROM devices WHERE network_id = ?', [$id]);
        $changed = $existing !== null && ($existing['cidr'] !== $cidr || $existing['server_ip'] !== $serverIp);

        if ($changed && $deviceCount > 0) {
            $errors[] = t('network_locked');
        }
    }

    $values = [
        'name' => $name,
        'description' => post_str('description', 255) ?: null,
        'cidr' => $cidr,
        'server_ip' => $serverIp,
        'allowed_ips' => $allowed,
        'dns' => ($dns ?? '') !== '' ? $dns : null,
        'keepalive' => max(0, min(300, post_int('keepalive'))),
        'nat' => isset($_POST['nat']) ? 1 : 0,
        'fw_default' => post_str('fw_default') === 'allow' ? 'allow' : 'deny',
        'interface_id' => $interfaceId,
    ];

    return [$values, $errors, $newPort];
}

/**
 * Validates the firewall rule form. Returns [values, errorOrNull].
 */
function rule_form_values(): array
{
    $destinationInput = post_str('destination', 18);

    if (filter_var($destinationInput, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $destinationInput .= '/32';
    }

    $destination = ipv4_cidr_normalize($destinationInput);
    $protocol = post_str('protocol', 5);
    $protocol = in_array($protocol, ['any', 'tcp', 'udp', 'icmp'], true) ? $protocol : 'any';
    $portsInput = post_str('ports', 100);
    $ports = null;
    $error = null;

    if ($destination === null) {
        $error = t('invalid_destination');
    } elseif ($portsInput !== '') {
        if (!in_array($protocol, ['tcp', 'udp'], true)) {
            $error = t('ports_need_protocol');
        } else {
            $ports = normalize_ports($portsInput);
            $error = $ports === null ? t('invalid_ports') : null;
        }
    }

    $values = [
        'action' => post_str('rule_action') === 'deny' ? 'deny' : 'allow',
        'destination' => $destination,
        'protocol' => $protocol,
        'ports' => $ports,
        'description' => post_str('description', 255) ?: null,
    ];

    return [$values, $error];
}

function rule_summary(array $values): string
{
    return $values['action'] . ' ' . $values['destination'] . ' ' . $values['protocol'] . ' ' . ($values['ports'] ?? '-');
}

if (is_post()) {
    csrf_check();
    $action = post_str('action', 20);
    $id = post_int('id');

    if ($action === 'save') {
        [$values, $errors, $newPort] = network_form_values($id);

        if ($errors !== []) {
            flash('error', implode(' ', array_unique($errors)));
            redirect('admin/networks.php?edit=' . ($id ?: 'new'));
        }

        $previous = $id > 0 ? network_get($id) : null;

        if ($values['interface_id'] === 0) {
            $values['interface_id'] = wg_interface_create($newPort);
        }

        $params = array_values($values);

        if ($id > 0) {
            $params[] = $id;
            db_exec(
                'UPDATE networks SET name = ?, description = ?, cidr = ?, server_ip = ?, allowed_ips = ?, '
                . 'dns = ?, keepalive = ?, nat = ?, fw_default = ?, interface_id = ? WHERE id = ?',
                $params
            );
        } else {
            db_exec(
                'INSERT INTO networks (name, description, cidr, server_ip, allowed_ips, dns, keepalive, nat, fw_default, interface_id) '
                . 'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                $params
            );
            $id = (int) db()->lastInsertId();
        }

        wg_interfaces_cleanup();

        // Clients of a network that moved to another server need a new configuration.
        $moved = $previous !== null && (int) ($previous['interface_id'] ?? 0) !== $values['interface_id'];
        $deviceCount = (int) db_value('SELECT COUNT(*) FROM devices WHERE network_id = ?', [$id]);

        if ($moved && $deviceCount > 0) {
            flash('warning', t('interface_changed_devices', ['n' => $deviceCount]));
        }

        wg_bump_config_version();
        audit('network_saved', $values['name'] . ' ' . $values['cidr'] . ' default=' . $values['fw_default']);
        flash('success', t('saved'));
        redirect('admin/networks.php?edit=' . $id);
    }

    if ($action === 'save_interface') {
        $interface = wg_interface_get(post_int('interface_id'));
        $port = post_int('listen_port');
        $manualKey = post_str('public_key_manual', 44);

        if ($interface === null) {
            redirect('admin/networks.php');
        }

        if ($port < 1 || $port > 65535 || wg_port_taken($port, (int) $interface['id'])) {
            flash('error', t('invalid_listen_port'));
        } elseif ($manualKey !== '' && !wg_valid_key($manualKey)) {
            flash('error', t('invalid_key'));
        } else {
            db_exec(
                'UPDATE wg_interfaces SET listen_port = ?, public_key_manual = ? WHERE id = ?',
                [$port, $manualKey !== '' ? $manualKey : null, $interface['id']]
            );
            wg_bump_config_version();
            audit('wg_interface_saved', $interface['name'] . ' port=' . $port);
            flash('success', (int) $interface['listen_port'] !== $port ? t('interface_port_changed') : t('saved'));
        }

        redirect('admin/networks.php#servers');
    }

    if ($action === 'delete' && $id > 0) {
        $network = network_get($id);
        $devices = (int) db_value('SELECT COUNT(*) FROM devices WHERE network_id = ?', [$id]);

        if ($network !== null && $devices > 0) {
            flash('error', t('network_has_devices', ['n' => $devices]));
        } elseif ($network !== null) {
            db_exec('DELETE FROM networks WHERE id = ?', [$id]);
            wg_interfaces_cleanup();
            wg_bump_config_version();
            audit('network_deleted', $network['name'] . ' ' . $network['cidr']);
            flash('success', t('deleted'));
        }

        redirect('admin/networks.php');
    }

    if (in_array($action, ['add_rule', 'update_rule'], true) && $id > 0 && network_get($id) !== null) {
        [$values, $error] = rule_form_values();
        $ruleId = post_int('rule_id');

        if ($error !== null) {
            flash('error', $error);
            redirect('admin/networks.php?edit=' . $id . ($action === 'update_rule' ? '&rule=' . $ruleId : '') . '#rules');
        }

        if ($action === 'add_rule') {
            $position = (int) db_value('SELECT COALESCE(MAX(position), 0) + 10 FROM firewall_rules WHERE network_id = ?', [$id]);
            db_exec(
                'INSERT INTO firewall_rules (network_id, position, action, destination, protocol, ports, description) '
                . 'VALUES (?, ?, ?, ?, ?, ?, ?)',
                [$id, $position, $values['action'], $values['destination'], $values['protocol'], $values['ports'], $values['description']]
            );
            audit('firewall_rule_added', 'network=' . $id . ' ' . rule_summary($values));
        } else {
            $updated = db_exec(
                'UPDATE firewall_rules SET action = ?, destination = ?, protocol = ?, ports = ?, description = ? '
                . 'WHERE id = ? AND network_id = ?',
                [$values['action'], $values['destination'], $values['protocol'], $values['ports'], $values['description'], $ruleId, $id]
            );

            if ($updated > 0) {
                audit('firewall_rule_updated', 'network=' . $id . ' rule=' . $ruleId . ' ' . rule_summary($values));
            }

            flash('success', t('saved'));
        }

        wg_bump_config_version();
        redirect('admin/networks.php?edit=' . $id . '#rules');
    }

    if ($action === 'delete_rule' && $id > 0) {
        db_exec('DELETE FROM firewall_rules WHERE id = ? AND network_id = ?', [post_int('rule_id'), $id]);
        firewall_renumber($id);
        wg_bump_config_version();
        audit('firewall_rule_deleted', 'network=' . $id . ' rule=' . post_int('rule_id'));
        redirect('admin/networks.php?edit=' . $id . '#rules');
    }

    if ($action === 'move_rule' && $id > 0) {
        $rules = firewall_rules($id);
        $ruleId = post_int('rule_id');
        $direction = post_str('direction') === 'up' ? -1 : 1;
        $index = array_search($ruleId, array_map('intval', array_column($rules, 'id')), true);

        if ($index !== false && isset($rules[$index + $direction])) {
            $swap = $rules[$index + $direction];
            db_exec('UPDATE firewall_rules SET position = ? WHERE id = ?', [$swap['position'], $ruleId]);
            db_exec('UPDATE firewall_rules SET position = ? WHERE id = ?', [$rules[$index]['position'], $swap['id']]);
            wg_bump_config_version();
        }

        redirect('admin/networks.php?edit=' . $id . '#rules');
    }

    redirect('admin/networks.php');
}

$editParam = get_str('edit', 10);
$editing = null;

if ($editParam === 'new') {
    $editing = [
        'id' => 0,
        'name' => '',
        'description' => '',
        'cidr' => '',
        'server_ip' => '',
        'allowed_ips' => '',
        'dns' => '',
        'keepalive' => 25,
        'nat' => 1,
        'fw_default' => 'deny',
        'interface_id' => 0,
    ];
} elseif ($editParam !== '') {
    $editing = network_get((int) $editParam);
}

$list = db_all(
    'SELECT n.*, '
    . '(SELECT COUNT(*) FROM devices d WHERE d.network_id = n.id) AS device_count, '
    . '(SELECT COUNT(*) FROM firewall_rules r WHERE r.network_id = n.id) AS rule_count '
    . 'FROM networks n ORDER BY n.name'
);

render_header(t('nav_networks'));
?>
<div class="page-head">
    <h1><?= e(t('nav_networks')) ?></h1>
    <a class="btn btn-primary" href="<?= e(url('admin/networks.php?edit=new')) ?>"><?= e(t('new_network')) ?></a>
</div>
<p class="muted"><?= e(t('networks_intro')) ?></p>

<?php if ($editing !== null): ?>
    <?php
    $isFull = str_contains((string) $editing['allowed_ips'], '0.0.0.0/0');
    $locked = $editing['id'] && (int) db_value('SELECT COUNT(*) FROM devices WHERE network_id = ?', [$editing['id']]) > 0;
    ?>
    <section class="card">
        <h2><?= e($editing['id'] ? t('edit_network') . ': ' . $editing['name'] : t('new_network')) ?></h2>
        <form method="post" class="form grid-form">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="save">
            <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
            <label><?= e(t('name')) ?><input type="text" name="name" maxlength="100" required value="<?= e($editing['name']) ?>" placeholder="<?= e(t('network_name_placeholder')) ?>"></label>
            <label><?= e(t('description')) ?><input type="text" name="description" maxlength="255" value="<?= e($editing['description']) ?>"></label>
            <label><?= e(t('network')) ?>
                <input type="text" name="cidr" required placeholder="10.66.0.0/24" value="<?= e($editing['cidr']) ?>" <?= $locked ? 'readonly' : '' ?>>
                <?php if ($locked): ?>
                    <span class="hint"><?= e(t('network_locked')) ?></span>
                <?php endif; ?>
            </label>
            <label><?= e(t('server_ip')) ?>
                <input type="text" name="server_ip" required placeholder="10.66.0.1" value="<?= e($editing['server_ip']) ?>" <?= $locked ? 'readonly' : '' ?>>
            </label>
            <fieldset class="full">
                <legend><?= e(t('tunnel_mode')) ?></legend>
                <label class="check"><input type="radio" name="tunnel" value="split" <?= $isFull ? '' : 'checked' ?>> <?= e(t('split_tunnel')) ?></label>
                <label class="check"><input type="radio" name="tunnel" value="full" <?= $isFull ? 'checked' : '' ?>> <?= e(t('full_tunnel')) ?></label>
            </fieldset>
            <label class="full"><?= e(t('allowed_ips')) ?>
                <input type="text" name="allowed_ips" value="<?= e($isFull ? '' : $editing['allowed_ips']) ?>" placeholder="10.0.0.0/8, 192.168.1.0/24">
                <span class="hint"><?= e(t('allowed_ips_hint')) ?></span>
            </label>
            <?php
            $interfaceNetworks = wg_interface_networks();

            // An existing network without an interface runs on the primary one.
            $currentInterfaceId = (int) ($editing['interface_id'] ?? 0);

            if ($currentInterfaceId === 0 && $editing['id']) {
                $currentInterfaceId = (int) (wg_primary_interface()['id'] ?? 0);
            }
            ?>
            <label class="full"><?= e(t('wg_server')) ?>
                <select name="interface" id="network-interface">
                    <?php foreach (wg_interfaces_all() as $interface): ?>
                        <?php
                        $names = array_column($interfaceNetworks[(int) $interface['id']] ?? [], 'name');
                        $current = $currentInterfaceId === (int) $interface['id'];
                        ?>
                        <option value="<?= (int) $interface['id'] ?>" <?= $current ? 'selected' : '' ?>>
                            <?= e($interface['name'] . ' – ' . t('port') . ' ' . $interface['listen_port'] . ($names !== [] ? ' (' . implode(', ', $names) . ')' : '')) ?>
                        </option>
                    <?php endforeach; ?>
                    <option value="new" <?= $currentInterfaceId === 0 ? 'selected' : '' ?>><?= e(t('interface_new')) ?></option>
                </select>
                <span class="hint"><?= e(t('interface_hint')) ?></span>
            </label>
            <label data-show-when="#network-interface" data-show-value="new"><?= e(t('new_server_port')) ?>
                <input type="number" name="new_port" min="1" max="65535" placeholder="<?= wg_next_free_port() ?>">
                <span class="hint"><?= e(t('new_server_port_hint', ['port' => wg_next_free_port()])) ?></span>
            </label>
            <label><?= e(t('dns_servers')) ?><input type="text" name="dns" value="<?= e($editing['dns']) ?>" placeholder="10.0.0.10, 10.0.0.11"></label>
            <label><?= e(t('keepalive')) ?><input type="number" name="keepalive" min="0" max="300" value="<?= (int) $editing['keepalive'] ?>"></label>
            <label><?= e(t('fw_default')) ?>
                <select name="fw_default">
                    <option value="deny" <?= $editing['fw_default'] === 'deny' ? 'selected' : '' ?>><?= e(t('fw_default_deny')) ?></option>
                    <option value="allow" <?= $editing['fw_default'] === 'allow' ? 'selected' : '' ?>><?= e(t('fw_default_allow')) ?></option>
                </select>
            </label>
            <label class="check"><input type="checkbox" name="nat" value="1" <?= (int) $editing['nat'] === 1 ? 'checked' : '' ?>> <?= e(t('nat_enabled')) ?></label>
            <div class="full">
                <button type="submit" class="btn btn-primary"><?= e(t('save')) ?></button>
                <a class="btn btn-ghost" href="<?= e(url('admin/networks.php')) ?>"><?= e(t('cancel')) ?></a>
            </div>
        </form>
        <p class="small muted"><?= e(t('profile_change_note')) ?></p>
    </section>

    <?php if ($editing['id']): ?>
        <?php
        $rules = firewall_rules((int) $editing['id']);
        $editRuleId = get_int('rule');
        $editRule = null;

        foreach ($rules as $candidate) {
            if ((int) $candidate['id'] === $editRuleId) {
                $editRule = $candidate;
            }
        }

        $form = $editRule ?? [
            'id' => 0,
            'action' => 'allow',
            'destination' => '',
            'protocol' => 'any',
            'ports' => '',
            'description' => '',
        ];
        ?>
        <section class="card" id="rules">
            <h2><?= e(t('firewall_rules')) ?></h2>
            <p class="muted small"><?= e(t('firewall_intro')) ?></p>
            <table class="table">
                <thead>
                <tr>
                    <th>#</th>
                    <th><?= e(t('rule_action')) ?></th>
                    <th><?= e(t('destination')) ?></th>
                    <th><?= e(t('protocol')) ?></th>
                    <th><?= e(t('ports')) ?></th>
                    <th><?= e(t('description')) ?></th>
                    <th></th>
                </tr>
                </thead>
                <tbody>
                <?php foreach ($rules as $index => $rule): ?>
                    <tr<?= (int) $rule['id'] === $editRuleId ? ' class="row-selected"' : '' ?>>
                        <td><?= $index + 1 ?></td>
                        <td>
                            <span class="badge <?= $rule['action'] === 'allow' ? 'badge-ok' : 'badge-warn' ?>">
                                <?= e($rule['action'] === 'allow' ? t('allow') : t('deny')) ?>
                            </span>
                        </td>
                        <td class="mono"><?= e($rule['destination']) ?></td>
                        <td><?= e($rule['protocol'] === 'any' ? t('any') : strtoupper($rule['protocol'])) ?></td>
                        <td class="mono"><?= e($rule['ports'] ?: t('any')) ?></td>
                        <td class="small"><?= e($rule['description']) ?></td>
                        <td class="right nowrap">
                            <?php foreach (['up' => '↑', 'down' => '↓'] as $direction => $arrow): ?>
                                <form method="post" class="inline">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="move_rule">
                                    <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                                    <input type="hidden" name="rule_id" value="<?= (int) $rule['id'] ?>">
                                    <input type="hidden" name="direction" value="<?= e($direction) ?>">
                                    <button type="submit" class="btn btn-small btn-ghost"><?= e($arrow) ?></button>
                                </form>
                            <?php endforeach; ?>
                            <a class="btn btn-small btn-ghost" href="<?= e(url('admin/networks.php?edit=' . (int) $editing['id'] . '&rule=' . (int) $rule['id'] . '#rules')) ?>"><?= e(t('edit')) ?></a>
                            <form method="post" class="inline" data-confirm="<?= e(t('confirm_delete')) ?>">
                                <?= csrf_field() ?>
                                <input type="hidden" name="action" value="delete_rule">
                                <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                                <input type="hidden" name="rule_id" value="<?= (int) $rule['id'] ?>">
                                <button type="submit" class="btn btn-small btn-danger"><?= e(t('delete')) ?></button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                <tr class="muted">
                    <td>–</td>
                    <td colspan="6">
                        <?= e(t('fw_default')) ?>:
                        <strong><?= e($editing['fw_default'] === 'allow' ? t('fw_default_allow') : t('fw_default_deny')) ?></strong>
                    </td>
                </tr>
                </tbody>
            </table>

            <h3><?= e($editRule !== null ? t('edit_rule', ['n' => array_search($editRule, $rules, true) + 1]) : t('add_rule')) ?></h3>
            <form method="post" class="form-inline">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="<?= $editRule !== null ? 'update_rule' : 'add_rule' ?>">
                <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                <input type="hidden" name="rule_id" value="<?= (int) $form['id'] ?>">
                <label><?= e(t('rule_action')) ?>
                    <select name="rule_action">
                        <option value="allow" <?= $form['action'] === 'allow' ? 'selected' : '' ?>><?= e(t('allow')) ?></option>
                        <option value="deny" <?= $form['action'] === 'deny' ? 'selected' : '' ?>><?= e(t('deny')) ?></option>
                    </select>
                </label>
                <label><?= e(t('destination')) ?>
                    <input type="text" name="destination" required placeholder="10.0.10.0/24" size="16" value="<?= e($form['destination']) ?>">
                </label>
                <label><?= e(t('protocol')) ?>
                    <select name="protocol">
                        <?php foreach (['any' => t('any'), 'tcp' => 'TCP', 'udp' => 'UDP', 'icmp' => 'ICMP'] as $value => $label): ?>
                            <option value="<?= e($value) ?>" <?= $form['protocol'] === $value ? 'selected' : '' ?>><?= e($label) ?></option>
                        <?php endforeach; ?>
                    </select>
                </label>
                <label><?= e(t('ports')) ?>
                    <input type="text" name="ports" placeholder="443, 3389, 8000-8100" size="14" value="<?= e($form['ports']) ?>">
                </label>
                <label><?= e(t('description')) ?>
                    <input type="text" name="description" maxlength="255" value="<?= e($form['description']) ?>">
                </label>
                <?php if ($editRule !== null): ?>
                    <button type="submit" class="btn btn-primary"><?= e(t('save')) ?></button>
                    <a class="btn btn-ghost" href="<?= e(url('admin/networks.php?edit=' . (int) $editing['id'] . '#rules')) ?>"><?= e(t('cancel')) ?></a>
                <?php else: ?>
                    <button type="submit" class="btn btn-primary"><?= e(t('add')) ?></button>
                <?php endif; ?>
            </form>
        </section>

        <?php if ((int) $editing['id'] > 0): ?>
            <form method="post" data-confirm="<?= e(t('confirm_delete')) ?>">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="delete">
                <input type="hidden" name="id" value="<?= (int) $editing['id'] ?>">
                <button type="submit" class="btn btn-danger"><?= e(t('delete_network')) ?></button>
            </form>
        <?php endif; ?>
    <?php endif; ?>
<?php endif; ?>

<div class="card">
    <table class="table">
        <thead>
        <tr>
            <th><?= e(t('name')) ?></th>
            <th><?= e(t('network')) ?></th>
            <th><?= e(t('wg_server')) ?></th>
            <th><?= e(t('tunnel_mode')) ?></th>
            <th><?= e(t('fw_default')) ?></th>
            <th><?= e(t('firewall_rules')) ?></th>
            <th><?= e(t('devices')) ?></th>
        </tr>
        </thead>
        <tbody>
        <?php foreach ($list as $network): ?>
            <tr>
                <td>
                    <a href="<?= e(url('admin/networks.php?edit=' . (int) $network['id'])) ?>"><?= e($network['name']) ?></a>
                    <div class="small muted"><?= e($network['description']) ?></div>
                </td>
                <td class="mono"><?= e($network['cidr']) ?></td>
                <td class="mono"><?= e(wg_network_interface($network)['name'] ?? '–') ?></td>
                <td><?= e(str_contains($network['allowed_ips'], '0.0.0.0/0') ? t('full') : t('split')) ?></td>
                <td>
                    <span class="badge <?= $network['fw_default'] === 'deny' ? 'badge-ok' : 'badge-warn' ?>">
                        <?= e($network['fw_default'] === 'allow' ? t('fw_default_allow') : t('fw_default_deny')) ?>
                    </span>
                </td>
                <td><?= (int) $network['rule_count'] ?></td>
                <td><?= (int) $network['device_count'] ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>

<section class="card" id="servers">
    <h2><?= e(t('wg_servers')) ?></h2>
    <p class="muted small"><?= e(t('wg_servers_intro')) ?></p>
    <?php $interfaceNetworks = wg_interface_networks(); ?>
    <table class="table">
        <thead>
        <tr>
            <th><?= e(t('interface')) ?></th>
            <th><?= e(t('networks')) ?></th>
            <th><?= e(t('endpoint')) ?></th>
            <th><?= e(t('server_pubkey')) ?></th>
            <th><?= e(t('listen_port')) ?> / <?= e(t('server_pubkey_manual')) ?></th>
        </tr>
        </thead>
        <tbody>
        <?php foreach (wg_interfaces_all() as $interface): ?>
            <?php $pubkey = wg_interface_pubkey($interface); ?>
            <tr>
                <td class="mono"><?= e($interface['name']) ?></td>
                <td class="small"><?= e(implode(', ', array_column($interfaceNetworks[(int) $interface['id']] ?? [], 'name')) ?: '–') ?></td>
                <td class="mono small"><?= e(setting('wg_endpoint_host') !== '' ? wg_endpoint($interface) : '–') ?></td>
                <td class="mono small">
                    <?php if (wg_valid_key($pubkey)): ?>
                        <?= e($pubkey) ?>
                    <?php else: ?>
                        <span class="badge badge-warn"><?= e(t('waiting_for_agent')) ?></span>
                    <?php endif; ?>
                </td>
                <td>
                    <form method="post" class="form-inline">
                        <?= csrf_field() ?>
                        <input type="hidden" name="action" value="save_interface">
                        <input type="hidden" name="interface_id" value="<?= (int) $interface['id'] ?>">
                        <input type="number" name="listen_port" min="1" max="65535" required class="input-port"
                               value="<?= (int) $interface['listen_port'] ?>" aria-label="<?= e(t('listen_port')) ?>">
                        <input type="text" name="public_key_manual" maxlength="44" class="mono"
                               value="<?= e($interface['public_key_manual'] ?? '') ?>"
                               placeholder="<?= e(t('server_pubkey_manual_placeholder')) ?>" aria-label="<?= e(t('server_pubkey_manual')) ?>">
                        <button type="submit" class="btn btn-small"><?= e(t('save')) ?></button>
                    </form>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <p class="hint"><?= e(t('wg_servers_ports_hint')) ?></p>
</section>
<?php
render_footer();
