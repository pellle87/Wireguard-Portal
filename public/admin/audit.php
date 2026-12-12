<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

require_admin();

$page = max(1, get_int('page'));
$perPage = 100;
$search = get_str('q', 100);
$params = [];
$where = '';

if ($search !== '') {
    $where = 'WHERE actor LIKE ? OR action LIKE ? OR details LIKE ?';
    $like = '%' . $search . '%';
    $params = [$like, $like, $like];
}

$offset = ($page - 1) * $perPage;
$rows = db_all(
    'SELECT * FROM audit_log ' . $where . ' ORDER BY id DESC LIMIT ' . ($perPage + 1) . ' OFFSET ' . $offset,
    $params
);
$hasMore = count($rows) > $perPage;
$rows = array_slice($rows, 0, $perPage);

render_header(t('nav_audit'));
?>
<h1><?= e(t('nav_audit')) ?></h1>

<form method="get" class="form-inline search">
    <input type="search" name="q" value="<?= e($search) ?>" placeholder="<?= e(t('search')) ?>">
    <button type="submit" class="btn btn-ghost"><?= e(t('search')) ?></button>
</form>

<div class="card">
    <table class="table">
        <thead>
        <tr>
            <th><?= e(t('time')) ?></th>
            <th><?= e(t('actor')) ?></th>
            <th><?= e(t('event')) ?></th>
            <th><?= e(t('details')) ?></th>
            <th>IP</th>
        </tr>
        </thead>
        <tbody>
        <?php foreach ($rows as $row): ?>
            <tr>
                <td class="nowrap"><?= e(format_datetime($row['created_at'])) ?></td>
                <td><?= e($row['actor']) ?></td>
                <td class="mono small"><?= e($row['action']) ?></td>
                <td class="small"><?= e($row['details']) ?></td>
                <td class="mono small"><?= e($row['ip']) ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>

<div class="pager">
    <?php if ($page > 1): ?>
        <a class="btn btn-ghost" href="<?= e(url('admin/audit.php?page=' . ($page - 1) . '&q=' . rawurlencode($search))) ?>">← <?= e(t('newer')) ?></a>
    <?php endif; ?>
    <?php if ($hasMore): ?>
        <a class="btn btn-ghost" href="<?= e(url('admin/audit.php?page=' . ($page + 1) . '&q=' . rawurlencode($search))) ?>"><?= e(t('older')) ?> →</a>
    <?php endif; ?>
</div>
<?php
render_footer();
