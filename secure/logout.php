<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    die('405 Method Not Allowed: Gunakan POST untuk logout.');
}

verify_csrf();

$_SESSION = [];
if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires' => time() - 42000,
        'path' => $params['path'],
        'httponly' => $params['httponly'],
        'secure' => $params['secure'],
        'samesite' => $params['samesite'],
    ]);
}
session_destroy();

header('Clear-Site-Data: "cookies", "storage", "cache"');
header('Location: login.php');
exit;
