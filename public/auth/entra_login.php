<?php
declare(strict_types=1);

require dirname(__DIR__, 2) . '/src/bootstrap.php';

if (!entra_enabled()) {
    redirect('login.php');
}

redirect(entra_authorize_url());
