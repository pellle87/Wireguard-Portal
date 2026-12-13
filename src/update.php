<?php
declare(strict_types=1);

/*
 * In-app update from signed GitHub releases.
 *
 * Every release asset Wireguard-Portal-<version>.zip is signed twice:
 *   <zip>.ed25519.sig  – Ed25519 (always verified, via libsodium)
 *   <zip>.mldsa65.sig  – ML-DSA-65 (verified with the openssl CLI when it
 *                        supports ML-DSA, i.e. OpenSSL 3.5+)
 * The public keys are in keys/ and are part of the signed package itself.
 */

const UPDATE_REPO = 'pellle87/Wireguard-Portal';
const UPDATE_ASSET_PREFIX = 'Wireguard-Portal-';
const UPDATE_CHECK_INTERVAL = 6 * 3600;
const UPDATE_MAX_SIZE = 50 * 1024 * 1024;

function update_is_docker(): bool
{
    return getenv('WGPORTAL_DOCKER') === '1';
}

/**
 * Cached information about the latest release (or null).
 */
function update_info(): ?array
{
    $cache = json_decode(setting('update_cache'), true);

    return is_array($cache) ? $cache : null;
}

function update_available(): bool
{
    $info = update_info();

    return $info !== null
        && !empty($info['version'])
        && version_compare((string) $info['version'], APP_VERSION, '>');
}

/**
 * Asks GitHub for the latest release. Cached for UPDATE_CHECK_INTERVAL.
 */
function update_check(bool $force = false): ?array
{
    if (update_is_docker()) {
        return null;
    }

    $last = (int) setting('update_last_check', '0');

    if (!$force && $last > time() - UPDATE_CHECK_INTERVAL) {
        return update_info();
    }

    setting_set('update_last_check', (string) time());

    [$status, , $json] = http_request(
        'GET',
        'https://api.github.com/repos/' . UPDATE_REPO . '/releases/latest',
        [
            'Accept: application/vnd.github+json',
            'User-Agent: WG-Portal/' . APP_VERSION,
        ]
    );

    if ($status !== 200 || $json === null) {
        throw new RuntimeException('GitHub returned HTTP ' . $status);
    }

    $version = ltrim((string) ($json['tag_name'] ?? ''), 'v');

    if (!preg_match('/^\d+\.\d+(\.\d+)?$/', $version)) {
        throw new RuntimeException('Unexpected release tag.');
    }

    $zipName = UPDATE_ASSET_PREFIX . $version . '.zip';
    $assets = [];

    foreach ($json['assets'] ?? [] as $asset) {
        $name = (string) ($asset['name'] ?? '');
        $urlValue = (string) ($asset['browser_download_url'] ?? '');

        if (!str_starts_with($urlValue, 'https://github.com/' . UPDATE_REPO . '/releases/download/')) {
            continue;
        }

        if ($name === $zipName) {
            $assets['zip'] = $urlValue;
        } elseif ($name === $zipName . '.ed25519.sig') {
            $assets['ed25519'] = $urlValue;
        } elseif ($name === $zipName . '.mldsa65.sig') {
            $assets['mldsa65'] = $urlValue;
        }
    }

    $info = [
        'version' => $version,
        'name' => mb_substr((string) ($json['name'] ?? $version), 0, 200),
        'notes' => mb_substr((string) ($json['body'] ?? ''), 0, 20000),
        'published_at' => (string) ($json['published_at'] ?? ''),
        'html_url' => 'https://github.com/' . UPDATE_REPO . '/releases/tag/v' . $version,
        'assets' => $assets,
    ];

    setting_set('update_cache', (string) json_encode($info));

    return $info;
}

/**
 * Downloads a release asset (follows GitHub's redirect to its CDN).
 */
function update_download(string $source, string $target): void
{
    $handle = fopen($target, 'wb');

    if ($handle === false) {
        throw new RuntimeException('Cannot write ' . $target);
    }

    $ch = curl_init($source);

    curl_setopt_array($ch, [
        CURLOPT_FILE => $handle,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 5,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
        CURLOPT_TIMEOUT => 120,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HTTPHEADER => ['User-Agent: WG-Portal/' . APP_VERSION],
        CURLOPT_NOPROGRESS => false,
        CURLOPT_XFERINFOFUNCTION => static fn ($ch, $total, $done) => $done > UPDATE_MAX_SIZE ? 1 : 0,
    ]);

    $ok = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    fclose($handle);

    if ($ok === false || $status !== 200) {
        throw new RuntimeException('Download failed (HTTP ' . $status . ').');
    }
}

function update_ed25519_public_key(): string
{
    $pem = (string) file_get_contents(APP_ROOT . '/keys/ed25519.pub.pem');
    $der = base64_decode((string) preg_replace('/-----[^-]+-----|\s/', '', $pem), true);
    $prefix = hex2bin('302a300506032b6570032100');

    if ($der === false || strlen($der) !== 44 || !str_starts_with($der, $prefix)) {
        throw new RuntimeException('Invalid Ed25519 public key.');
    }

    return substr($der, 12);
}

function openssl_binary(): ?string
{
    foreach (['/usr/bin/openssl', '/usr/local/bin/openssl'] as $candidate) {
        if (is_executable($candidate)) {
            return $candidate;
        }
    }

    return null;
}

/**
 * Runs a command (array form, no shell). Returns [exitCode, output].
 */
function run_command(array $command): array
{
    $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);

    if (!is_resource($process)) {
        return [-1, ''];
    }

    $output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);

    return [proc_close($process), (string) $output];
}

function update_mldsa_supported(): bool
{
    $binary = openssl_binary();

    if ($binary === null) {
        return false;
    }

    [$code, $output] = run_command([$binary, 'list', '-signature-algorithms']);

    return $code === 0 && stripos($output, 'ML-DSA-65') !== false;
}

/**
 * Verifies both signatures of a downloaded package. Returns a status text.
 */
function update_verify(string $zip, string $edSig, ?string $mlSig): string
{
    $data = (string) file_get_contents($zip);
    $signature = (string) file_get_contents($edSig);

    if (strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES
        || !sodium_crypto_sign_verify_detached($signature, $data, update_ed25519_public_key())) {
        throw new RuntimeException('Ed25519 signature is invalid.');
    }

    if (!update_mldsa_supported()) {
        return 'Ed25519 OK, ML-DSA-65 not checked (OpenSSL < 3.5)';
    }

    if ($mlSig === null) {
        throw new RuntimeException('ML-DSA-65 signature is missing.');
    }

    [$code, $output] = run_command([
        (string) openssl_binary(),
        'pkeyutl',
        '-verify',
        '-rawin',
        '-pubin',
        '-inkey', APP_ROOT . '/keys/mldsa65.pub.pem',
        '-in', $zip,
        '-sigfile', $mlSig,
    ]);

    if ($code !== 0 || stripos($output, 'Signature Verified Successfully') === false) {
        throw new RuntimeException('ML-DSA-65 signature is invalid.');
    }

    return 'Ed25519 OK, ML-DSA-65 OK';
}

/**
 * Directories that must be writable for an in-place update.
 */
function update_writable_problems(): array
{
    $problems = [];
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator(APP_ROOT, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );

    if (!is_writable(APP_ROOT)) {
        $problems[] = APP_ROOT;
    }

    foreach ($iterator as $item) {
        if (str_contains($item->getPathname(), '/.git')) {
            continue;
        }

        if (!is_writable($item->getPathname())) {
            $problems[] = substr($item->getPathname(), strlen(APP_ROOT) + 1);
        }

        if (count($problems) >= 10) {
            break;
        }
    }

    return $problems;
}

function remove_tree(string $path): void
{
    if (!file_exists($path)) {
        return;
    }

    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );

    foreach ($iterator as $item) {
        $item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
    }

    rmdir($path);
}

/**
 * Downloads, verifies and installs the latest release in place.
 * Returns a status message. config.php and .env are never touched.
 */
function update_install(): string
{
    if (update_is_docker()) {
        throw new RuntimeException('Docker installations are updated by pulling a new image.');
    }

    if (!class_exists('ZipArchive')) {
        throw new RuntimeException('PHP extension zip is required.');
    }

    $info = update_check(true);

    if ($info === null || !version_compare($info['version'], APP_VERSION, '>')) {
        throw new RuntimeException('No newer version available.');
    }

    if (empty($info['assets']['zip']) || empty($info['assets']['ed25519'])) {
        throw new RuntimeException('Release is missing the package or its signature.');
    }

    $problems = update_writable_problems();

    if ($problems !== []) {
        throw new RuntimeException('Not writable by the web server: ' . implode(', ', $problems));
    }

    $work = sys_get_temp_dir() . '/wgportal-update-' . bin2hex(random_bytes(8));

    if (!mkdir($work, 0700)) {
        throw new RuntimeException('Cannot create temp directory.');
    }

    try {
        $zip = $work . '/package.zip';
        $edSig = $work . '/package.ed25519.sig';
        $mlSig = null;

        update_download($info['assets']['zip'], $zip);
        update_download($info['assets']['ed25519'], $edSig);

        if (!empty($info['assets']['mldsa65'])) {
            $mlSig = $work . '/package.mldsa65.sig';
            update_download($info['assets']['mldsa65'], $mlSig);
        }

        $verification = update_verify($zip, $edSig, $mlSig);

        $archive = new ZipArchive();

        if ($archive->open($zip) !== true) {
            throw new RuntimeException('Cannot open package.');
        }

        $root = 'Wireguard-Portal/';

        for ($i = 0; $i < $archive->numFiles; $i++) {
            $name = (string) $archive->getNameIndex($i);

            if (!str_starts_with($name, $root) || str_contains($name, '..') || str_contains($name, "\0") || str_contains($name, '\\')) {
                $archive->close();
                throw new RuntimeException('Unexpected path in package: ' . $name);
            }
        }

        $extractDir = $work . '/extract';
        $archive->extractTo($extractDir);
        $archive->close();

        $source = $extractDir . '/' . rtrim($root, '/');
        $packageVersion = trim((string) @file_get_contents($source . '/VERSION'));

        if ($packageVersion !== $info['version']) {
            throw new RuntimeException('Package version does not match the release.');
        }

        update_copy_tree($source, APP_ROOT);

        if (function_exists('opcache_reset')) {
            opcache_reset();
        }

        audit('update_installed', APP_VERSION . ' -> ' . $packageVersion . ' (' . $verification . ')');

        return $packageVersion . ' – ' . $verification;
    } finally {
        remove_tree($work);
    }
}

function update_copy_tree(string $source, string $target): void
{
    $skip = ['config.php', '.env'];
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($source, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );

    foreach ($iterator as $item) {
        $relative = substr($item->getPathname(), strlen($source) + 1);

        if (in_array($relative, $skip, true)) {
            continue;
        }

        $destination = $target . '/' . $relative;

        if ($item->isDir()) {
            if (!is_dir($destination) && !mkdir($destination, 0755, true)) {
                throw new RuntimeException('Cannot create ' . $relative);
            }

            continue;
        }

        $temporary = $destination . '.update-tmp';

        if (!copy($item->getPathname(), $temporary) || !rename($temporary, $destination)) {
            @unlink($temporary);
            throw new RuntimeException('Cannot write ' . $relative);
        }
    }
}
