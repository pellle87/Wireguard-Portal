<?php
declare(strict_types=1);

function db(): PDO
{
    static $pdo = null;

    if ($pdo !== null) {
        return $pdo;
    }

    $c = config()['db'];
    $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $c['host'], (int) $c['port'], $c['name']);

    $pdo = new PDO($dsn, $c['user'], $c['pass'], [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);

    // Keep MariaDB's NOW()/CURRENT_TIMESTAMP in the same time zone as PHP's date().
    $pdo->exec("SET time_zone = '" . date('P') . "'");

    return $pdo;
}

function db_one(string $sql, array $params = []): ?array
{
    $stmt = db()->prepare($sql);
    $stmt->execute($params);
    $row = $stmt->fetch();

    return $row === false ? null : $row;
}

function db_all(string $sql, array $params = []): array
{
    $stmt = db()->prepare($sql);
    $stmt->execute($params);

    return $stmt->fetchAll();
}

function db_value(string $sql, array $params = []): mixed
{
    $stmt = db()->prepare($sql);
    $stmt->execute($params);
    $value = $stmt->fetchColumn();

    return $value === false ? null : $value;
}

function db_exec(string $sql, array $params = []): int
{
    $stmt = db()->prepare($sql);
    $stmt->execute($params);

    return $stmt->rowCount();
}

/**
 * Applies pending SQL migrations from sql/migrations (runs automatically).
 */
function db_migrate(): void
{
    $files = glob(APP_ROOT . '/sql/migrations/*.sql') ?: [];
    sort($files);

    $pdo = db();
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS migrations ('
        . ' name VARCHAR(191) NOT NULL PRIMARY KEY,'
        . ' applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP'
        . ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4'
    );

    $applied = $pdo->query('SELECT name FROM migrations')->fetchAll(PDO::FETCH_COLUMN);
    $pending = array_filter($files, fn ($f) => !in_array(basename($f), $applied, true));

    if ($pending === []) {
        return;
    }

    $locked = (int) db_value("SELECT GET_LOCK('wgportal_migrate', 30)");

    if ($locked !== 1) {
        throw new RuntimeException('Could not acquire migration lock.');
    }

    try {
        $applied = $pdo->query('SELECT name FROM migrations')->fetchAll(PDO::FETCH_COLUMN);

        foreach ($pending as $file) {
            $name = basename($file);

            if (in_array($name, $applied, true)) {
                continue;
            }

            $sql = (string) file_get_contents($file);
            $statements = preg_split('/;\s*$/m', $sql) ?: [];

            foreach ($statements as $statement) {
                if (trim($statement) === '') {
                    continue;
                }

                try {
                    $pdo->exec($statement);
                } catch (PDOException $e) {
                    throw new RuntimeException($name . ': ' . $e->getMessage(), 0, $e);
                }
            }

            db_exec('INSERT INTO migrations (name) VALUES (?)', [$name]);
        }
    } finally {
        db_value("SELECT RELEASE_LOCK('wgportal_migrate')");
    }
}
