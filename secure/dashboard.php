<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';
$user = require_login();

$pdo = get_db();
$stmt = $pdo->prepare("SELECT COUNT(*) FROM notes WHERE user_id = ?");
$stmt->execute([(int)$user['id']]);
$noteCount = (int)$stmt->fetchColumn();

$pageTitle = 'Dashboard — Secure Lab';
$activePage = 'dashboard';
require __DIR__ . '/partials/header.php';
?>

<main class="container">
  <section class="card">
    <h1>Dashboard Pengguna</h1>
    <p>Selamat datang, <strong><?= e($user['full_name']) ?></strong> (<code><?= e($user['username']) ?></code>).</p>

    <div class="grid-2">
      <div class="card card-muted">
        <h3>Status Keamanan Akun &amp; Session</h3>
        <ul class="clean-list">
          <li><strong>User ID:</strong> <?= (int)$user['id'] ?></li>
          <li><strong>Username:</strong> <code><?= e($user['username']) ?></code></li>
          <li><strong>Email:</strong> <?= e($user['email']) ?></li>
          <li><strong>Role:</strong> <span class="badge"><?= e($user['role']) ?></span></li>
          <li><strong>Hash Password (V3):</strong> <span class="badge badge-ok">Bcrypt + Salt (Cost 12)</span></li>
          <li><strong>Cookie Policy (V5):</strong> <span class="badge badge-ok">HttpOnly, SameSite=Strict</span></li>
          <li><strong>Jumlah Catatan Anda:</strong> <?= $noteCount ?></li>
        </ul>
      </div>

      <div class="card card-flush">
        <h3>Akses Cepat Fitur</h3>
        <p class="hint">Uji kembali payload yang berhasil di versi vulnerable untuk memastikan 100% diblokir di versi ini.</p>
        <div class="btn-row">
          <a class="btn btn-primary" href="notes.php">Catatan &amp; Pencarian (F4/F5)</a>
          <a class="btn btn-secondary" href="profile.php">Edit Profil (F6)</a>
        </div>
      </div>
    </div>
  </section>

  <section class="card">
    <h2>Perbaikan Keamanan yang Diterapkan (V1–V7)</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Kerentanan</th>
          <th>Mitigasi di Versi Secure</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>V1</strong></td>
          <td>SQL Injection</td>
          <td><code>PDO::prepare()</code> + parameterized queries dengan <code>ATTR_EMULATE_PREPARES = false</code>.</td>
        </tr>
        <tr>
          <td><strong>V2</strong></td>
          <td>XSS (Stored &amp; Reflected)</td>
          <td>Output encoding <code>htmlspecialchars(..., ENT_QUOTES, 'UTF-8')</code> + strict CSP nonce.</td>
        </tr>
        <tr>
          <td><strong>V3</strong></td>
          <td>Penyimpanan Password Lemah</td>
          <td><code>password_hash(..., PASSWORD_BCRYPT)</code> + salt acak per pengguna &amp; validasi kompleksitas.</td>
        </tr>
        <tr>
          <td><strong>V4</strong></td>
          <td>CSRF</td>
          <td>Token CSRF acak 256-bit per sesi divalidasi dengan <code>hash_equals()</code> pada semua aksi <code>POST</code>.</td>
        </tr>
        <tr>
          <td><strong>V5</strong></td>
          <td>Session/Cookie Tidak Aman</td>
          <td><code>HttpOnly</code>, <code>SameSite=Strict</code>, <code>use_strict_mode=1</code>, dan <code>session_regenerate_id(true)</code> saat login.</td>
        </tr>
        <tr>
          <td><strong>V6</strong></td>
          <td>Brute Force</td>
          <td>Rate limiting 5 percobaan gagal per 10 menit, lalu lockout sementara 5 menit (HTTP 429).</td>
        </tr>
        <tr>
          <td><strong>V7</strong></td>
          <td>Broken Access Control (IDOR)</td>
          <td>Verifikasi kepemilikan <code>user_id === $_SESSION['user_id']</code> di server (HTTP 403 jika tidak berhak).</td>
        </tr>
      </tbody>
    </table>
  </section>
</main>

<?php require __DIR__ . '/partials/footer.php'; ?>
