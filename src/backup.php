<?php
declare(strict_types=1);

/*
 * Backups of the application files and the database.
 *
 * A backup is one zip file:
 *   files/…        – the application folder (config.php, .env and backups excluded)
 *   database.sql   – one SQL statement per line, so it can be restored line by line
 *   backup.json    – version, time and reason
 *
 * Backups are taken automatically before every update, and can be taken,
 * downloaded, restored and deleted on the Update page. They are stored
 * outside the web root when possible.
 */

const BACKUP_KEEP_AUTOMATIC = 5;
const BACKUP_NAME_PATTERN = '/^wgportal-[0-9A-Za-z.]+-\d{8}-\d{6}-[a-f0-9]{12}\.zip$/';

/**
 * Paths (relative to APP_ROOT) that belong to the installation, not the release.
 * They are never backed up, replaced or removed by the updater.
 */
function app_local_path(string $relative): bool
{
    $relative = ltrim(str_replace('\\', '/', $relative), '/');

    if (in_array($relative, ['config.php', '.env', 'maintenance.flag'], true)) {
        return true;
    }

    foreach (['backups/', '.git/'] as $prefix) {
        if (str_starts_with($relative . '/', $prefix)) {
            return true;
        }
    }

    return str_ends_with($relative, '.update-tmp');
}

/**
 * Where backups are kept, in order of preference:
 *  1. the folder chosen on the Update page (setting backup_dir)
 *  2. wgportal-backups next to the application folder (outside the web root)
 *  3. backups/ inside the application folder (protected by .htaccess)
 * Returns null when none of them is writable.
 */
function backup_dir(): ?string
{
    $chosen = rtrim(trim(setting('backup_dir')), '/');

    if ($chosen !== '') {
        if (!is_dir($chosen)) {
            @mkdir($chosen, 0750, true);
        }

        if (is_dir($chosen) && is_writable($chosen)) {
            backup_guard_dir($chosen);

            return $chosen;
        }
    }

    $outside = dirname(APP_ROOT) . '/wgportal-backups';

    if ((is_dir($outside) || @mkdir($outside, 0750)) && is_writable($outside)) {
        return $outside;
    }

    $inside = APP_ROOT . '/backups';

    if (!is_dir($inside)) {
        @mkdir($inside, 0750);
    }

    if (is_dir($inside) && is_writable($inside)) {
        backup_guard_dir($inside);

        return $inside;
    }

    return null;
}

/**
 * A backup folder inside the application folder gets an .htaccess that denies
 * everything (Apache) and an empty index.html.
 */
function backup_guard_dir(string $dir): void
{
    $real = rtrim((string) realpath($dir), '/') . '/';
    $app = rtrim((string) realpath(APP_ROOT), '/') . '/';

    if (!str_starts_with($real, $app)) {
        return;
    }

    if (!is_file($dir . '/.htaccess')) {
        @file_put_contents($dir . '/.htaccess', "Require all denied\n");
    }

    if (!is_file($dir . '/index.html')) {
        @file_put_contents($dir . '/index.html', '');
    }
}

function backup_dir_in_app(string $dir): bool
{
    $real = rtrim((string) realpath($dir), '/') . '/';

    return str_starts_with($real, rtrim((string) realpath(APP_ROOT), '/') . '/');
}

/**
 * Validates a backup file name and returns its full path (or null).
 */
function backup_path(string $name): ?string
{
    $dir = backup_dir();

    if ($dir === null || !preg_match(BACKUP_NAME_PATTERN, $name)) {
        return null;
    }

    $path = $dir . '/' . $name;

    return is_file($path) ? $path : null;
}

/**
 * All backups, newest first.
 */
function backup_list(): array
{
    $dir = backup_dir();

    if ($dir === null) {
        return [];
    }

    $list = [];

    foreach (glob($dir . '/wgportal-*.zip') ?: [] as $path) {
        $name = basename($path);

        if (!preg_match(BACKUP_NAME_PATTERN, $name)) {
            continue;
        }

        $meta = backup_meta($path);

        $list[] = [
            'name' => $name,
            'size' => (int) filesize($path),
            'time' => (int) filemtime($path),
            'version' => (string) ($meta['version'] ?? '?'),
            'reason' => (string) ($meta['reason'] ?? ''),
        ];
    }

    usort($list, fn ($a, $b) => $b['time'] <=> $a['time']);

    return $list;
}

function backup_meta(string $path): array
{
    $zip = new ZipArchive();

    if ($zip->open($path) !== true) {
        return [];
    }

    $json = $zip->getFromName('backup.json');
    $zip->close();

    $meta = json_decode((string) $json, true);

    return is_array($meta) ? $meta : [];
}

/**
 * Files of the installation (relative paths), local files excluded.
 */
function app_files(string $root): array
{
    $files = [];
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );

    foreach ($iterator as $item) {
        $relative = substr($item->getPathname(), strlen($root) + 1);

        if (app_local_path($relative) || $item->isDir() || $item->isLink()) {
            continue;
        }

        $files[] = $relative;
    }

    sort($files);

    return $files;
}

/**
 * Takes a backup of the files and the database. Returns the file name.
 * $reason: manual, update or restore.
 */
function backup_create(string $reason): string
{
    if (!class_exists('ZipArchive')) {
        throw new RuntimeException('PHP extension zip is required.');
    }

    $dir = backup_dir();

    if ($dir === null) {
        throw new RuntimeException('No writable backup folder.');
    }

    $version = preg_replace('/[^0-9A-Za-z.]/', '', APP_VERSION) ?: 'dev';

    // The random part keeps the name unguessable: a backup contains the database.
    $name = 'wgportal-' . $version . '-' . date('Ymd-His') . '-' . bin2hex(random_bytes(6)) . '.zip';
    $path = $dir . '/' . $name;
    $dump = tempnam(sys_get_temp_dir(), 'wgportal-dump-');

    try {
        backup_db_dump($dump);

        $zip = new ZipArchive();

        if ($zip->open($path, ZipArchive::CREATE | ZipArchive::EXCL) !== true) {
            throw new RuntimeException('Cannot create ' . $name);
        }

        foreach (app_files(APP_ROOT) as $relative) {
            $zip->addFile(APP_ROOT . '/' . $relative, 'files/' . $relative);
        }

        $zip->addFile($dump, 'database.sql');
        $zip->addFromString('backup.json', (string) json_encode([
            'version' => APP_VERSION,
            'created' => date('c'),
            'reason' => $reason,
        ]));

        if (!$zip->close()) {
            throw new RuntimeException('Cannot write ' . $name);
        }

        @chmod($path, 0640);
    } catch (Throwable $e) {
        @unlink($path);
        throw $e;
    } finally {
        @unlink($dump);
    }

    audit('backup_created', $name . ' (' . $reason . ')');

    return $name;
}

/**
 * Removes the oldest automatic backups, keeping BACKUP_KEEP_AUTOMATIC.
 * Manual backups are only removed by an administrator.
 */
function backup_prune(): void
{
    $automatic = array_values(array_filter(backup_list(), fn ($b) => $b['reason'] !== 'manual'));

    foreach (array_slice($automatic, BACKUP_KEEP_AUTOMATIC) as $old) {
        $path = backup_path($old['name']);

        if ($path !== null) {
            @unlink($path);
        }
    }
}

/**
 * Writes the database as SQL, one statement per line. Returns the row count.
 */
function backup_db_dump(string $file): int
{
    $pdo = db();
    $out = fopen($file, 'wb');

    if ($out === false) {
        throw new RuntimeException('Cannot write the database dump.');
    }

    $rows = 0;

    try {
        fwrite($out, '-- WG Portal ' . APP_VERSION . ' database dump ' . date('c') . "\n");
        fwrite($out, "SET FOREIGN_KEY_CHECKS=0;\n");

        foreach (db_tables() as $table) {
            $create = $pdo->query('SHOW CREATE TABLE `' . $table . '`')->fetch(PDO::FETCH_NUM);

            fwrite($out, 'DROP TABLE IF EXISTS `' . $table . "`;\n");
            fwrite($out, str_replace(["\r\n", "\n", "\r"], ' ', (string) $create[1]) . ";\n");

            $statement = $pdo->query('SELECT * FROM `' . $table . '`');

            while (($row = $statement->fetch(PDO::FETCH_ASSOC)) !== false) {
                $columns = '`' . implode('`, `', array_keys($row)) . '`';
                $values = [];

                foreach ($row as $value) {
                    // quote() escapes \n and \r, so every statement stays on one line.
                    $values[] = $value === null ? 'NULL' : $pdo->quote((string) $value);
                }

                fwrite($out, 'INSERT INTO `' . $table . '` (' . $columns . ') VALUES (' . implode(', ', $values) . ");\n");
                $rows++;
            }
        }

        fwrite($out, "SET FOREIGN_KEY_CHECKS=1;\n");
    } finally {
        fclose($out);
    }

    return $rows;
}

/**
 * Base tables of the current database.
 */
function db_tables(): array
{
    $tables = [];

    foreach (db()->query("SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'")->fetchAll(PDO::FETCH_NUM) as $row) {
        if (preg_match('/^[A-Za-z0-9_]+$/', (string) $row[0])) {
            $tables[] = (string) $row[0];
        }
    }

    return $tables;
}

/**
 * Replaces the whole database with a dump read from $stream.
 * Tables that are not in the dump (added by a newer version) are dropped.
 */
function backup_db_restore($stream): int
{
    $pdo = db();
    $pdo->exec('SET FOREIGN_KEY_CHECKS=0');
    $count = 0;

    try {
        foreach (db_tables() as $table) {
            $pdo->exec('DROP TABLE IF EXISTS `' . $table . '`');
        }

        while (($line = fgets($stream)) !== false) {
            $line = rtrim($line, "\r\n");

            if ($line === '' || str_starts_with($line, '--')) {
                continue;
            }

            $pdo->exec($line);
            $count++;
        }
    } finally {
        $pdo->exec('SET FOREIGN_KEY_CHECKS=1');
    }

    return $count;
}

/**
 * Extracts a zip safely: only entries under $prefix, no absolute paths,
 * no "..", no backslashes. Returns the folder with the extracted $prefix.
 */
function zip_extract_checked(string $zipFile, string $prefix, string $target): string
{
    $zip = new ZipArchive();

    if ($zip->open($zipFile) !== true) {
        throw new RuntimeException('Cannot open ' . basename($zipFile));
    }

    $names = [];

    for ($i = 0; $i < $zip->numFiles; $i++) {
        $name = (string) $zip->getNameIndex($i);

        if (!str_starts_with($name, $prefix)) {
            continue;
        }

        if (str_contains($name, '..') || str_contains($name, "\0") || str_contains($name, '\\') || str_starts_with($name, '/')) {
            $zip->close();
            throw new RuntimeException('Unexpected path in package: ' . $name);
        }

        $names[] = $name;
    }

    if ($names === [] || !$zip->extractTo($target, $names)) {
        $zip->close();
        throw new RuntimeException('Cannot extract ' . basename($zipFile));
    }

    $zip->close();

    return $target . '/' . rtrim($prefix, '/');
}

/**
 * Restores files and database from a backup. A safety backup of the current
 * state is taken first. Returns the restored version.
 */
function backup_restore(string $name): string
{
    $path = backup_path($name);

    if ($path === null) {
        throw new RuntimeException('Backup not found.');
    }

    $problems = update_preflight();

    if ($problems['blocking'] !== []) {
        throw new RuntimeException(implode(' ', $problems['blocking']));
    }

    $meta = backup_meta($path);
    $safety = backup_create('restore');
    $work = sys_get_temp_dir() . '/wgportal-restore-' . bin2hex(random_bytes(8));

    if (!mkdir($work, 0700)) {
        throw new RuntimeException('Cannot create temp directory.');
    }

    maintenance_on();

    try {
        $source = zip_extract_checked($path, 'files/', $work);

        update_apply_tree($source, APP_ROOT);

        $zip = new ZipArchive();
        $zip->open($path);
        $stream = $zip->getStream('database.sql');

        if ($stream === false) {
            $zip->close();
            throw new RuntimeException('The backup contains no database.');
        }

        backup_db_restore($stream);
        fclose($stream);
        $zip->close();

        if (function_exists('opcache_reset')) {
            opcache_reset();
        }
    } finally {
        maintenance_off();
        remove_tree($work);
    }

    audit('backup_restored', $name . ' (safety backup ' . $safety . ')');

    return (string) ($meta['version'] ?? '?');
}

/*
 * Maintenance mode: while files are being replaced, other requests get a
 * short 503 instead of a half-updated application. A stale flag (older than
 * 15 minutes, e.g. after a crash) is ignored.
 */
function maintenance_on(): void
{
    @file_put_contents(APP_ROOT . '/maintenance.flag', (string) time());
}

function maintenance_off(): void
{
    @unlink(APP_ROOT . '/maintenance.flag');
}

function maintenance_active(): bool
{
    $flag = APP_ROOT . '/maintenance.flag';

    return is_file($flag) && (int) @file_get_contents($flag) > time() - 900;
}
