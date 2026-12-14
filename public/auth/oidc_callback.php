<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

if (!oidc_enabled()) {
    redirect('login.php');
}

try {
    [$claims, $refreshToken] = oidc_handle_callback();
    $user = oidc_provision_user($claims, $refreshToken);
    login_user($user, 'oidc');
    redirect('index.php');
} catch (DomainException $e) {
    flash('error', $e->getMessage());
} catch (Throwable $e) {
    error_log('wgportal oidc login: ' . $e->getMessage());
    audit('login_failed', 'oidc: ' . $e->getMessage(), null, 'anonymous');
    flash('error', t('oidc_login_failed'));
}

redirect('login.php');
