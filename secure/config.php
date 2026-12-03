<?php
declare(strict_types=1);

/**
 * Konfigurasi aplikasi versi SECURE.
 * Default menggunakan SQLite terpisah agar langsung berjalan di localhost.
 * Untuk Laragon / MySQL: ubah DB_DRIVER menjadi 'mysql' atau set env DB_DRIVER=mysql.
 */
define('APP_MODE', 'secure');
define('APP_NAME', 'SecureLogin Lab — Secure Edition');

define('DB_DRIVER', getenv('DB_DRIVER') ?: 'sqlite'); // 'sqlite' atau 'mysql'
define('SQLITE_PATH', __DIR__ . '/storage/secure.sqlite');

define('MYSQL_HOST', getenv('MYSQL_HOST') ?: '127.0.0.1');
define('MYSQL_PORT', getenv('MYSQL_PORT') ?: '3306');
define('MYSQL_DB', getenv('MYSQL_DB') ?: 'securelogin_secure');
define('MYSQL_USER', getenv('MYSQL_USER') ?: 'root');
define('MYSQL_PASS', getenv('MYSQL_PASS') ?: '');

define('MAX_LOGIN_ATTEMPTS', 5);
define('LOGIN_WINDOW_SECONDS', 600);  // 10 menit
define('LOCKOUT_SECONDS', 300);       // 5 menit
