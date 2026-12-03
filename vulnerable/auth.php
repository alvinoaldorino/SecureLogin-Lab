<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';

/**
 * V5 (RENTAN): Konfigurasi session & cookie tidak aman.
 * - httponly = false (cookie dapat dicuri oleh JavaScript / XSS via document.cookie)
 * - secure = false
 * - samesite = '' (rentan CSRF pada lingkungan tertentu)
 * - Tidak ada session_regenerate_id(true) saat login (Session Fixation)
 */
if (session_status() === PHP_SESSION_NONE) {
    ini_set('session.use_strict_mode', '0');
    session_name('VULN_SESSID');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'httponly' => false,
        'secure' => false,
        'samesite' => '',
    ]);
    session_start();
}

function current_user(): ?array
{
    if (empty($_SESSION['user_id'])) {
        return null;
    }
    $pdo = get_db();
    $stmt = $pdo->prepare("SELECT id, username, full_name, email, role, password_hash, created_at FROM users WHERE id = ?");
    $stmt->execute([$_SESSION['user_id']]);
    $user = $stmt->fetch();
    return $user ?: null;
}

function require_login(): array
{
    $user = current_user();
    if (!$user) {
        header('Location: login.php');
        exit;
    }
    return $user;
}
