<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

if (!oidc_enabled()) {
    redirect('login.php');
}

try {
    redirect(oidc_authorize_url());
} catch (Throwable $e) {
    error_log('wgportal oidc login: ' . $e->getMessage());
    flash('error', t('oidc_login_failed'));
    redirect('login.php');
}
