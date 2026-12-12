<?php
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';

if (!is_post()) {
    redirect('index.php');
}

csrf_check();
save_theme(post_str('theme', 5));
redirect(safe_return_path(post_str('return', 500)));
