<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

if (!entra_enabled()) {
    redirect('login.php');
}

try {
    $claims = entra_handle_callback();
    $user = entra_provision_user($claims);
    login_user($user, 'entra');
    redirect('index.php');
} catch (DomainException $e) {
    flash('error', $e->getMessage());
} catch (Throwable $e) {
    error_log('wgportal entra login: ' . $e->getMessage());
    audit('login_failed', 'entra: ' . $e->getMessage(), null, 'anonymous');
    flash('error', t('entra_login_failed'));
}

redirect('login.php');
