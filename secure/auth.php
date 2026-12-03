<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/security.php';

send_security_headers();

/**
 * V5 (AMAN): Konfigurasi session & cookie yang aman.
 * - use_strict_mode = 1 (menolak session ID buatan attacker)
 * - httponly = true (tidak dapat dibaca oleh JavaScript)
 * - samesite = 'Strict' (perlindungan tambahan terhadap CSRF)
 * - secure = true otomatis saat HTTPS (atau jika FORCE_SECURE_COOKIE=1)
 */
if (session_status() === PHP_SESSION_NONE) {
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');

    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443)
        || (getenv('FORCE_SECURE_COOKIE') === '1');

    session_name('SECURE_SESSID');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'httponly' => true,
        'secure' => $isHttps,
        'samesite' => 'Strict',
    ]);
    session_start();
}

function current_user(): ?array
{
    if (empty($_SESSION['user_id'])) {
        return null;
    }
    $pdo = get_db();
    $stmt = $pdo->prepare("SELECT id, username, full_name, email, role, created_at FROM users WHERE id = ?");
    $stmt->execute([(int)$_SESSION['user_id']]);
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

function get_client_ip(): string
{
    return $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
}

/**
 * V6 (AMAN): Cek apakah pasangan username + IP sedang dikunci sementara.
 * Mengembalikan sisa detik lockout, atau 0 jika tidak terkunci.
 */
function get_lockout_remaining(PDO $pdo, string $username, string $ip): int
{
    $stmt = $pdo->prepare("SELECT attempt_count, first_attempt_at, locked_until FROM login_attempts WHERE username = ? AND ip_address = ?");
    $stmt->execute([$username, $ip]);
    $row = $stmt->fetch();
    if (!$row) {
        return 0;
    }

    $now = time();
    if (!empty($row['locked_until']) && (int)$row['locked_until'] > $now) {
        return (int)$row['locked_until'] - $now;
    }

    if (!empty($row['locked_until']) && (int)$row['locked_until'] <= $now) {
        clear_login_attempts($pdo, $username, $ip);
    }
    return 0;
}

function record_failed_login(PDO $pdo, string $username, string $ip): int
{
    $now = time();
    $stmt = $pdo->prepare("SELECT id, attempt_count, first_attempt_at FROM login_attempts WHERE username = ? AND ip_address = ?");
    $stmt->execute([$username, $ip]);
    $row = $stmt->fetch();

    if (!$row || ($now - (int)$row['first_attempt_at']) > LOGIN_WINDOW_SECONDS) {
        if ($row) {
            $upd = $pdo->prepare("UPDATE login_attempts SET attempt_count = 1, first_attempt_at = ?, locked_until = NULL WHERE id = ?");
            $upd->execute([$now, $row['id']]);
        } else {
            $ins = $pdo->prepare("INSERT INTO login_attempts (username, ip_address, attempt_count, first_attempt_at, locked_until) VALUES (?, ?, 1, ?, NULL)");
            $ins->execute([$username, $ip, $now]);
        }
        return MAX_LOGIN_ATTEMPTS - 1;
    }

    $newCount = (int)$row['attempt_count'] + 1;
    $lockedUntil = $newCount >= MAX_LOGIN_ATTEMPTS ? ($now + LOCKOUT_SECONDS) : null;

    $upd = $pdo->prepare("UPDATE login_attempts SET attempt_count = ?, locked_until = ? WHERE id = ?");
    $upd->execute([$newCount, $lockedUntil, $row['id']]);

    return max(0, MAX_LOGIN_ATTEMPTS - $newCount);
}

function clear_login_attempts(PDO $pdo, string $username, string $ip): void
{
    $stmt = $pdo->prepare("DELETE FROM login_attempts WHERE username = ? AND ip_address = ?");
    $stmt->execute([$username, $ip]);
}
