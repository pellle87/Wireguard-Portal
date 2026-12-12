<?php
declare(strict_types=1);

const SUPPORTED_LANGS = ['sv', 'en'];

function current_lang(): string
{
    $user = current_user();

    if ($user !== null && in_array($user['lang'], SUPPORTED_LANGS, true)) {
        return $user['lang'];
    }

    $default = setting('default_lang', 'sv');

    return in_array($default, SUPPORTED_LANGS, true) ? $default : 'sv';
}

/**
 * Translates a key. Placeholders like {name} are replaced from $vars.
 */
function t(string $key, array $vars = []): string
{
    static $strings = [];

    $lang = current_lang();

    if (!isset($strings[$lang])) {
        $strings[$lang] = require APP_ROOT . '/lang/' . $lang . '.php';
    }

    $text = $strings[$lang][$key] ?? $key;

    foreach ($vars as $name => $value) {
        $text = str_replace('{' . $name . '}', (string) $value, $text);
    }

    return $text;
}
