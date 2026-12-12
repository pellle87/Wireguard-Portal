<?php
declare(strict_types=1);

function e(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function asset(string $path): string
{
    $file = APP_ROOT . '/public/assets/' . $path;
    $version = is_file($file) ? (string) filemtime($file) : APP_VERSION;

    return url('assets/' . $path) . '?v=' . $version;
}

function format_datetime(?string $value): string
{
    if ($value === null || $value === '') {
        return '–';
    }

    return date('Y-m-d H:i', strtotime($value));
}

function time_ago(?string $value): string
{
    if ($value === null || $value === '') {
        return t('never');
    }

    $seconds = time() - strtotime($value);

    if ($seconds < 120) {
        return t('just_now');
    }

    if ($seconds < 3600) {
        return t('minutes_ago', ['n' => intdiv($seconds, 60)]);
    }

    if ($seconds < 86400) {
        return t('hours_ago', ['n' => intdiv($seconds, 3600)]);
    }

    return format_datetime($value);
}

function render_header(string $title, bool $minimal = false): void
{
    $user = current_user();
    $appName = setting('app_name');
    $script = (string) ($_SERVER['SCRIPT_NAME'] ?? '');
    $isAdminPage = str_contains($script, '/admin/');

    require APP_ROOT . '/src/partials/header.php';
}

function render_footer(): void
{
    require APP_ROOT . '/src/partials/footer.php';
}

function nav_link(string $path, string $label, bool $matchSection = false): string
{
    $script = (string) ($_SERVER['SCRIPT_NAME'] ?? '');
    $folder = basename(dirname($script));
    $current = in_array($folder, ['admin', 'auth', 'api'], true) ? $folder . '/' . basename($script) : basename($script);
    $section = $matchSection && str_starts_with($current, 'admin/');
    $active = ($current === $path || $section) ? ' class="active"' : '';

    return '<a href="' . e(url($path)) . '"' . $active . '>' . e($label) . '</a>';
}
