<?php
declare(strict_types=1);

/*
 * Colour theme: "auto" follows the operating system, or "light" / "dark".
 * Stored per user; visitors who are not signed in use a cookie.
 */

const THEMES = ['auto', 'light', 'dark'];
const THEME_COOKIE = 'wgportal_theme';

function current_theme(): string
{
    $user = current_user();

    if ($user !== null && in_array($user['theme'] ?? null, THEMES, true)) {
        return $user['theme'];
    }

    $cookie = (string) ($_COOKIE[THEME_COOKIE] ?? '');

    return in_array($cookie, THEMES, true) ? $cookie : 'auto';
}

function next_theme(string $theme): string
{
    return match ($theme) {
        'auto' => 'dark',
        'dark' => 'light',
        default => 'auto',
    };
}

/**
 * Static inline SVG icon for the theme button (trusted markup, no user data).
 */
function theme_icon(string $theme): string
{
    $paths = match ($theme) {
        'dark' => '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
        'light' => '<circle cx="12" cy="12" r="4"/>'
            . '<path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
        default => '<circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/>',
    };

    return '<svg class="theme-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" '
        . 'stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        . $paths
        . '</svg>';
}

function save_theme(string $theme): void
{
    if (!in_array($theme, THEMES, true)) {
        return;
    }

    $user = current_user();

    if ($user !== null) {
        db_exec('UPDATE users SET theme = ? WHERE id = ?', [$theme, $user['id']]);
    }

    setcookie(THEME_COOKIE, $theme, [
        'expires' => time() + 365 * 86400,
        'path' => base_path(),
        'secure' => is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

/**
 * Relative path of the current page, used to return after changing theme.
 */
function current_page_path(): string
{
    $uri = (string) ($_SERVER['REQUEST_URI'] ?? '');
    $base = rtrim(base_path(), '/');

    if ($base !== '' && str_starts_with($uri, $base . '/')) {
        $uri = substr($uri, strlen($base));
    }

    return ltrim($uri, '/');
}

/**
 * Only allow returning to a local page of the portal.
 */
function safe_return_path(string $path): string
{
    if ($path === '' || !preg_match('#^[A-Za-z0-9_][A-Za-z0-9_./-]*\.php(\?[A-Za-z0-9_=&%.-]*)?$#', $path) || str_contains($path, '..')) {
        return 'index.php';
    }

    return $path;
}
