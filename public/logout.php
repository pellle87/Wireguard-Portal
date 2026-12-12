<?php
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';

if (!is_post()) {
    redirect('index.php');
}

csrf_check();

$user = current_user();

if ($user !== null) {
    audit('logout', '', (int) $user['id'], $user['username']);
}

logout_user();
redirect('login.php');
