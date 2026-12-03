<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';
$authUser = require_login();
$pdo = get_db();

$error = '';
$success = '';

// V7 (RENTAN - IDOR): Mengambil ID target dari query/POST tanpa memverifikasi kepemilikan.
$targetId = isset($_REQUEST['id']) ? (int)$_REQUEST['id'] : (int)$authUser['id'];

// V4 (RENTAN - CSRF) + V7 (IDOR Update): Mengubah profil siapa saja tanpa CSRF token dan tanpa cek session user_id.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $fullName = trim($_POST['full_name'] ?? '');
    $email = trim($_POST['email'] ?? '');

    if ($fullName === '' || $email === '') {
        $error = 'Nama lengkap dan email wajib diisi.';
    } else {
        $stmt = $pdo->prepare("UPDATE users SET full_name = ?, email = ? WHERE id = ?");
        $stmt->execute([$fullName, $email, $targetId]);
        $success = "Profil untuk User ID #$targetId berhasil diperbarui (tanpa CSRF token & tanpa cek kepemilikan).";
    }
}

$stmt = $pdo->prepare("SELECT id, username, full_name, email, role, created_at FROM users WHERE id = ?");
$stmt->execute([$targetId]);
$profileUser = $stmt->fetch();

if (!$profileUser) {
    http_response_code(404);
    die('User tidak ditemukan.');
}

$pageTitle = 'Profil — Vulnerable Lab';
$activePage = 'profile';
require __DIR__ . '/partials/header.php';
?>

<main class="container-narrow">
  <section class="card">
    <h1>Profil Pengguna (Versi Vulnerable)</h1>
    <p class="hint">
      Menampilkan User ID <strong>#<?= (int)$profileUser['id'] ?></strong> (<code><?= htmlspecialchars($profileUser['username']) ?></code>).
      Halaman ini rentan terhadap <strong>CSRF (V4)</strong> dan <strong>IDOR (V7)</strong>.
    </p>

    <?php if ((int)$profileUser['id'] !== (int)$authUser['id']): ?>
      <div class="alert alert-warn">
        Anda sedang melihat/mengubah profil milik user lain (IDOR terdeteksi)!
      </div>
    <?php endif; ?>

    <?php if ($error): ?>
      <div class="alert alert-error" role="alert"><?= htmlspecialchars($error) ?></div>
    <?php endif; ?>

    <?php if ($success): ?>
      <div class="alert alert-success" role="status"><?= htmlspecialchars($success) ?></div>
    <?php endif; ?>

    <!-- V4 (RENTAN): Tidak ada hidden input csrf_token -->
    <form action="profile.php?id=<?= (int)$profileUser['id'] ?>" method="POST">
      <input type="hidden" name="id" value="<?= (int)$profileUser['id'] ?>">

      <div class="field">
        <label for="username_ro">Username</label>
        <input type="text" id="username_ro" value="<?= htmlspecialchars($profileUser['username']) ?>" disabled>
      </div>

      <div class="field">
        <label for="full_name">Nama Lengkap</label>
        <input type="text" id="full_name" name="full_name" value="<?= htmlspecialchars($profileUser['full_name']) ?>" required>
      </div>

      <div class="field">
        <label for="email">Email</label>
        <input type="email" id="email" name="email" value="<?= htmlspecialchars($profileUser['email']) ?>" required>
      </div>

      <button type="submit" class="btn btn-primary">Simpan Perubahan</button>
    </form>

    <details class="lab-hint">
      <summary>Contoh Uji IDOR (V7) &amp; CSRF (V4)</summary>
      <ul style="padding-left:1.2rem; margin-bottom:0;">
        <li><strong>IDOR:</strong> Ganti URL ke <a href="profile.php?id=1"><code>profile.php?id=1</code></a> (Admin) atau <a href="profile.php?id=3"><code>profile.php?id=3</code></a> (Bob) saat login sebagai Alice.</li>
        <li><strong>CSRF:</strong> Buka file <code>docs/csrf-poc.html</code> saat sesi login aktif, lalu kirim form ke endpoint ini — perubahan tetap diproses karena tidak ada CSRF token.</li>
      </ul>
    </details>
  </section>
</main>

<?php require __DIR__ . '/partials/footer.php'; ?>
