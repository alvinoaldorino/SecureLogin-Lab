<?php
declare(strict_types=1);

/**
 * Konfigurasi aplikasi versi VULNERABLE.
 * Default menggunakan SQLite agar langsung berjalan di localhost tanpa setup MySQL.
 * Untuk Laragon / MySQL: ubah DB_DRIVER menjadi 'mysql' atau set env DB_DRIVER=mysql.
 */
define('APP_MODE', 'vulnerable');
define('APP_NAME', 'SecureLogin Lab — Vulnerable Edition');

define('DB_DRIVER', getenv('DB_DRIVER') ?: 'sqlite'); // 'sqlite' atau 'mysql'
define('SQLITE_PATH', __DIR__ . '/storage/vulnerable.sqlite');

define('MYSQL_HOST', getenv('MYSQL_HOST') ?: '127.0.0.1');
define('MYSQL_PORT', getenv('MYSQL_PORT') ?: '3306');
define('MYSQL_DB', getenv('MYSQL_DB') ?: 'securelogin_vuln');
define('MYSQL_USER', getenv('MYSQL_USER') ?: 'root');
define('MYSQL_PASS', getenv('MYSQL_PASS') ?: '');
