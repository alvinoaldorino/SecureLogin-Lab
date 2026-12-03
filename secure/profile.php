<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';
$authUser = require_login();
$pdo = get_db();

$error = '';
$success = '';
$authId = (int)$authUser['id'];

// V7 (AMAN): Verifikasi jika pengguna mencoba mengakses ?id= milik user lain
if (isset($_GET['id']) && (int)$_GET['id'] !== $authId) {
    http_response_code(403);
    $pageTitle = '403 Forbidden — Secure Lab';
    $activePage = 'profile';
    require __DIR__ . '/partials/header.php';
    echo '<main class="container-narrow"><section class="card"><h1>403 Forbidden</h1><div class="alert alert-error" role="alert">Akses ditolak: Anda tidak berhak melihat atau mengubah profil pengguna lain (IDOR dicegah).</div><a class="btn btn-secondary" href="profile.php">Kembali ke Profil Saya</a></section></main>';
    require __DIR__ . '/partials/footer.php';
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // V4 (AMAN): Validasi Anti-CSRF token
    verify_csrf();

    // V7 (AMAN): Cek jika POST menyertakan id yang berbeda dari session user_id
    if (isset($_POST['id']) && (int)$_POST['id'] !== $authId) {
        http_response_code(403);
        die('403 Forbidden: Tidak diizinkan mengubah profil pengguna lain.');
    }

    $fullName = trim($_POST['full_name'] ?? '');
    $email = trim($_POST['email'] ?? '');

    if ($fullName === '' || $email === '') {
        $error = 'Nama lengkap dan email wajib diisi.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Format email tidak valid.';
    } else {
        $stmt = $pdo->prepare("UPDATE users SET full_name = ?, email = ? WHERE id = ?");
        $stmt->execute([$fullName, $email, $authId]);
        $success = 'Profil Anda berhasil diperbarui dengan aman.';
        $authUser = require_login();
    }
}

$pageTitle = 'Profil — Secure Lab';
$activePage = 'profile';
require __DIR__ . '/partials/header.php';
?>

<main class="container-narrow">
  <section class="card">
    <h1>Profil Pengguna (Versi Secure)</h1>
    <p class="hint">
      Dilindungi <strong>Anti-CSRF Token (V4)</strong> dan <strong>Server-Side Ownership Check (V7)</strong>.
    </p>

    <?php if ($error): ?>
      <div class="alert alert-error" role="alert"><?= e($error) ?></div>
    <?php endif; ?>

    <?php if ($success): ?>
      <div class="alert alert-success" role="status"><?= e($success) ?></div>
    <?php endif; ?>

    <form action="profile.php" method="POST">
      <?= csrf_field() ?>

      <div class="field">
        <label for="username_ro">Username</label>
        <input type="text" id="username_ro" value="<?= e($authUser['username']) ?>" disabled>
      </div>

      <div class="field">
        <label for="full_name">Nama Lengkap</label>
        <input type="text" id="full_name" name="full_name" value="<?= e($authUser['full_name']) ?>" autocomplete="name" required>
      </div>

      <div class="field">
        <label for="email">Email</label>
        <input type="email" id="email" name="email" value="<?= e($authUser['email']) ?>" autocomplete="email" autocorrect="off" autocapitalize="none" spellcheck="false" required>
        <div class="error-msg">Masukkan alamat email yang valid.</div>
      </div>

      <button type="submit" class="btn btn-primary">Simpan Perubahan</button>
    </form>
  </section>
</main>

<?php require __DIR__ . '/partials/footer.php'; ?>
