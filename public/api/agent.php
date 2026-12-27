<?php
declare(strict_types=1);

/*
 * API used by wg-agent.sh on the WireGuard host (same host or remote).
 *   GET  ?action=interfaces -> all WireGuard interfaces: name, listen port, addresses
 *   GET  ?action=interface  -> the primary interface only (agents older than 0.18)
 *   GET  ?action=firewall   -> firewall rules per network
 *   GET  ?action=peers&if=wgN -> peer list of one interface (only [Peer] sections);
 *                              without "if": the primary interface
 *   GET  ?action=wait&version=N&timeout=S
 *                           -> long polling: answers "version=X" as soon as
 *                              the configuration changes (or after S seconds)
 *   POST ?action=report     -> per interface: "interface <name>", its public key
 *                              and "wg show <if> dump"
 */

define('WGPORTAL_NO_SESSION', true);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

function agent_authorized(): bool
{
    // Authorization is sometimes stripped by Apache/CGI, so X-WGPortal-Token is accepted too.
    $header = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? ''));
    $token = '';

    if (preg_match('/^Bearer\s+([A-Za-z0-9_-]{20,200})$/', $header, $matches)) {
        $token = $matches[1];
    } elseif (preg_match('/^[A-Za-z0-9_-]{20,200}$/', (string) ($_SERVER['HTTP_X_WGPORTAL_TOKEN'] ?? ''))) {
        $token = (string) $_SERVER['HTTP_X_WGPORTAL_TOKEN'];
    }

    if ($token === '') {
        return false;
    }
    $storedHash = setting('agent_token_hash');

    if ($storedHash !== '' && hash_equals($storedHash, hash('sha256', $token))) {
        return true;
    }

    $localToken = (string) (config()['local_agent_token'] ?? '');
    $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');

    return $localToken !== ''
        && in_array($remote, ['127.0.0.1', '::1'], true)
        && hash_equals($localToken, $token);
}

header('Cache-Control: no-store');

if (!agent_authorized()) {
    http_response_code(401);
    header('Content-Type: text/plain');
    exit("unauthorized\n");
}

setting_set('agent_last_seen', date('Y-m-d H:i:s'));
// Behind a trusted reverse proxy, the agent's own address (X-Forwarded-For).
setting_set('agent_last_ip', client_ip());

$action = get_str('action', 20);
header('Content-Type: text/plain; charset=utf-8');

if ($action === 'wait') {
    $known = (int) get_str('version', 20);
    $timeout = max(1, min(50, get_int('timeout') ?: 25));

    setting_set('agent_live_seen', date('Y-m-d H:i:s'));
    set_time_limit($timeout + 15);

    // Make sure proxies do not buffer the (tiny) answer.
    header('X-Accel-Buffering: no');

    $version = wg_wait_for_change($known, $timeout);
    echo 'version=' . $version . "\n";
    exit;
}

if ($action === 'interfaces') {
    echo wg_interfaces_export();
    exit;
}

if ($action === 'interface') {
    echo wg_interface_export();
    exit;
}

if ($action === 'firewall') {
    echo wg_firewall_export();
    exit;
}

if ($action === 'peers') {
    try {
        jobs_run_due();
    } catch (Throwable $e) {
        error_log('wgportal jobs: ' . $e->getMessage());
    }

    $interfaceName = get_str('if', 15);
    $interfaceId = null;

    if ($interfaceName !== '') {
        $interfaceId = (int) db_value('SELECT id FROM wg_interfaces WHERE name = ?', [$interfaceName]);

        if ($interfaceId === 0) {
            http_response_code(404);
            exit("unknown interface\n");
        }
    }

    header('X-Config-Version: ' . (int) setting('agent_config_version'));
    echo wg_peers_export($interfaceId);
    exit;
}

if ($action === 'report' && is_post()) {
    $body = (string) file_get_contents('php://input', false, null, 0, 2 * 1024 * 1024);
    wg_process_report($body);
    echo "ok\n";
    exit;
}

http_response_code(400);
echo "unknown action\n";
