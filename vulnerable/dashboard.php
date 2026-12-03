<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';
$user = require_login();

$pdo = get_db();
$noteCount = (int)$pdo->prepare("SELECT COUNT(*) FROM notes WHERE user_id = ?")
    ->execute([$user['id']]) ? (int)$pdo->query("SELECT COUNT(*) FROM notes WHERE user_id = " . (int)$user['id'])->fetchColumn() : 0;

$pageTitle = 'Dashboard — Vulnerable Lab';
$activePage = 'dashboard';
require __DIR__ . '/partials/header.php';
?>

<main class="container">
  <section class="card">
    <h1>Dashboard Pengguna</h1>
    <p>Selamat datang, <strong><?= $user['full_name'] ?></strong> (<code><?= $user['username'] ?></code>).</p>

    <div class="grid-2">
      <div class="card" style="margin-bottom:0; background: var(--surface-muted);">
        <h3>Informasi Akun &amp; Session (Lab Inspector)</h3>
        <ul style="padding-left:1.2rem; margin-bottom:0;">
          <li><strong>User ID:</strong> <?= (int)$user['id'] ?></li>
          <li><strong>Username:</strong> <code><?= $user['username'] ?></code></li>
          <li><strong>Email:</strong> <?= $user['email'] ?></li>
          <li><strong>Role:</strong> <span class="badge"><?= htmlspecialchars($user['role']) ?></span></li>
          <li><strong>Hash Password (V3):</strong> <code><?= htmlspecialchars($user['password_hash']) ?></code> (MD5 unsalted)</li>
          <li><strong>Session ID (V5):</strong> <code><?= htmlspecialchars(session_id()) ?></code></li>
          <li><strong>Jumlah Catatan Anda:</strong> <?= $noteCount ?></li>
        </ul>
      </div>

      <div class="card" style="margin-bottom:0;">
        <h3>Akses Cepat Fitur</h3>
        <p class="hint">Gunakan fitur di bawah ini untuk memverifikasi fungsi aplikasi sekaligus menguji kerentanan V1–V7.</p>
        <div style="display:flex; flex-wrap:wrap; gap:0.6rem;">
          <a class="btn btn-primary" href="notes.php">Catatan &amp; Pencarian (F4/F5)</a>
          <a class="btn btn-secondary" href="profile.php?id=<?= (int)$user['id'] ?>">Edit Profil (F6)</a>
        </div>
      </div>
    </div>
  </section>

  <section class="card">
    <h2>Peta Kerentanan di Versi Vulnerable (V1–V7)</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Kerentanan</th>
          <th>Lokasi</th>
          <th>Kondisi Sengaja Rentan</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>V1</strong></td>
          <td>SQL Injection</td>
          <td><code>login.php</code> &amp; <code>notes.php?q=</code></td>
          <td>Query SQL digabung langsung dari input user tanpa prepared statement.</td>
        </tr>
        <tr>
          <td><strong>V2</strong></td>
          <td>XSS (Stored &amp; Reflected)</td>
          <td><code>notes.php</code></td>
          <td>Output komentar dan kata kunci pencarian dicetak mentah tanpa <code>htmlspecialchars()</code> dan tanpa CSP.</td>
        </tr>
        <tr>
          <td><strong>V3</strong></td>
          <td>Penyimpanan Password Lemah</td>
          <td><code>register.php</code> &amp; <code>login.php</code></td>
          <td>Hash memakai <code>md5()</code> tanpa salt.</td>
        </tr>
        <tr>
          <td><strong>V4</strong></td>
          <td>CSRF</td>
          <td><code>profile.php</code> &amp; <code>notes.php</code></td>
          <td>Form POST tidak memiliki anti-CSRF token.</td>
        </tr>
        <tr>
          <td><strong>V5</strong></td>
          <td>Session/Cookie Tidak Aman</td>
          <td><code>auth.php</code> &amp; <code>login.php</code></td>
          <td><code>HttpOnly=false</code>, <code>SameSite</code> kosong, dan tanpa <code>session_regenerate_id()</code>.</td>
        </tr>
        <tr>
          <td><strong>V6</strong></td>
          <td>Tanpa Batas Brute Force</td>
          <td><code>login.php</code></td>
          <td>Tidak ada rate limiting atau lockout setelah percobaan gagal.</td>
        </tr>
        <tr>
          <td><strong>V7</strong></td>
          <td>Broken Access Control (IDOR)</td>
          <td><code>profile.php?id=</code> &amp; <code>notes.php?view_id=</code></td>
          <td>Server tidak mengecek kepemilikan data sebelum membaca/mengubah/menghapus.</td>
        </tr>
      </tbody>
    </table>
  </section>
</main>

<?php require __DIR__ . '/partials/footer.php'; ?>
