<?php
/** @var string $title */
/** @var bool $minimal */
/** @var ?array $user */
/** @var string $appName */
/** @var bool $isAdminPage */
?><!DOCTYPE html>
<?php $theme = current_theme(); ?>
<html lang="<?= e(current_lang()) ?>" data-theme="<?= e($theme) ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow, noarchive, nosnippet, noimageindex">
    <meta name="referrer" content="no-referrer">
    <meta name="csrf-token" content="<?= e(csrf_token()) ?>">
    <meta name="base-url" content="<?= e(url('')) ?>">
    <link rel="icon" href="<?= e(asset('favicon.svg')) ?>" type="image/svg+xml">
    <link rel="icon" href="<?= e(asset('favicon-32.png')) ?>" type="image/png" sizes="32x32">
    <link rel="apple-touch-icon" href="<?= e(asset('apple-touch-icon.png')) ?>">
    <meta name="theme-color" content="#88171a">
    <title><?= e($title) ?> – <?= e($appName) ?></title>
    <link rel="stylesheet" href="<?= e(asset('app.css')) ?>">
    <script src="<?= e(asset('jquery.min.js')) ?>"></script>
    <script src="<?= e(asset('app.js')) ?>"></script>
</head>
<body>
<header class="topbar">
    <a class="brand" href="<?= e(url('index.php')) ?>">
        <img class="brand-mark" src="<?= e(asset('favicon.svg')) ?>" alt="" width="28" height="28">
        <span><?= e($appName) ?></span>
    </a>
    <?php if (!$minimal && $user !== null): ?>
        <nav class="mainnav">
            <?= nav_link('index.php', t('nav_devices')) ?>
            <?= nav_link('profile.php', t('nav_profile')) ?>
            <?php if ($user['role'] === 'admin'): ?>
                <?= nav_link('admin/index.php', t('nav_admin'), true) ?>
            <?php endif; ?>
        </nav>
    <?php endif; ?>
    <div class="topbar-right">
        <form method="post" action="<?= e(url('theme.php')) ?>" class="theme-form">
            <?= csrf_field() ?>
            <input type="hidden" name="theme" value="<?= e(next_theme($theme)) ?>">
            <input type="hidden" name="return" value="<?= e(current_page_path()) ?>">
            <button type="submit" class="theme-toggle" title="<?= e(t('theme_' . $theme) . ' – ' . t('theme_change')) ?>" aria-label="<?= e(t('theme_change')) ?>">
                <?= theme_icon($theme) ?>
            </button>
        </form>
        <?php if (!$minimal && $user !== null): ?>
            <form method="post" action="<?= e(url('logout.php')) ?>" class="logout-form">
                <?= csrf_field() ?>
                <span class="who"><?= e($user['display_name'] ?: $user['username']) ?></span>
                <button type="submit" class="btn btn-small btn-ghost"><?= e(t('logout')) ?></button>
            </form>
        <?php endif; ?>
    </div>
</header>
<?php if (!$minimal && $user !== null && $user['role'] === 'admin' && $isAdminPage): ?>
    <nav class="subnav">
        <?= nav_link('admin/index.php', t('nav_overview')) ?>
        <?= nav_link('admin/users.php', t('nav_users')) ?>
        <?= nav_link('admin/networks.php', t('nav_networks')) ?>
        <?= nav_link('admin/profiles.php', t('nav_profiles')) ?>
        <?= nav_link('admin/settings.php', t('nav_settings')) ?>
        <?= nav_link('admin/audit.php', t('nav_audit')) ?>
        <?php if (!update_is_docker()): ?>
            <?= nav_link('admin/update.php', t('nav_update') . (update_available() ? ' •' : '')) ?>
        <?php endif; ?>
    </nav>
<?php endif; ?>
<main class="container<?= $minimal ? ' narrow' : '' ?>">
    <?php foreach (take_flashes() as $flash): ?>
        <div class="alert alert-<?= e($flash['type']) ?>"><?= e($flash['message']) ?></div>
    <?php endforeach; ?>
