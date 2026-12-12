<?php
/*
 * WG Portal – configuration.
 * Copy to config.php and adjust. In Docker the same values are read from
 * environment variables instead (see README.md).
 *
 * Generate an app key with:
 *   php -r 'echo "base64:" . base64_encode(random_bytes(32)) . PHP_EOL;'
 */

return [
    'db' => [
        'host' => '127.0.0.1',
        'port' => 3306,
        'name' => 'wgportal',
        'user' => 'wgportal',
        'pass' => 'change-me',
    ],

    // Used to encrypt WireGuard private keys, TOTP secrets and other secrets.
    // Never change it after installation – encrypted data would become unreadable.
    'app_key' => 'base64:REPLACE_ME',

    // Full public URL to the public/ folder, without trailing slash.
    // Used for the Entra redirect URI and as passkey (WebAuthn) origin.
    'base_url' => 'https://vpn.example.com',

    // Token for an agent running on the same host/container (optional).
    // Only accepted from 127.0.0.1 / ::1.
    'local_agent_token' => '',

    // Reverse proxies whose X-Forwarded-For header is trusted.
    'trusted_proxies' => [],
];
