<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';

if (current_user()) {
    header('Location: dashboard.php');
    exit;
}

$error = '';
$success = '';
$username = '';
$fullName = '';
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $username = trim($_POST['username'] ?? '');
    $fullName = trim($_POST['full_name'] ?? '');
    $email = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';

    if ($username === '' || $fullName === '' || $email === '' || $password === '') {
        $error = 'Semua kolom wajib diisi.';
    } elseif (!preg_match('/^[a-zA-Z0-9_]{3,30}$/', $username)) {
        $error = 'Username harus 3-30 karakter (huruf, angka, atau underscore).';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Format email tidak valid.';
    } elseif (!preg_match('/^(?=.*\d)(?=.*[a-z])(?=.*[A-Z])(?=.*[\W_]).{8,}$/', $password)) {
        $error = 'Password minimal 8 karakter dan wajib mengandung huruf besar, huruf kecil, angka, serta simbol.';
    } else {
        $pdo = get_db();
        $check = $pdo->prepare("SELECT id FROM users WHERE username = ?");
        $check->execute([$username]);
        if ($check->fetch()) {
            $error = 'Username sudah terdaftar.';
        } else {
            // V3 (AMAN): Password di-hash menggunakan bcrypt dengan salt acak per user.
            $strongHash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
            $stmt = $pdo->prepare("INSERT INTO users (username, full_name, email, password_hash, role) VALUES (?, ?, ?, ?, 'user')");
            $stmt->execute([$username, $fullName, $email, $strongHash]);
            $success = 'Registrasi berhasil dengan password hash bcrypt!';
            $username = $fullName = $email = '';
        }
    }
}

$pageTitle = 'Register — Secure Lab';
$activePage = 'register';
require __DIR__ . '/partials/header.php';
?>

<main class="container-narrow">
  <section class="card">
    <h1>Register (Versi Secure)</h1>
    <p class="hint">Password divalidasi kekuatannya dan disimpan menggunakan <code>bcrypt</code> + salt acak (V3).</p>

    <?php if ($error): ?>
      <div class="alert alert-error" role="alert"><?= e($error) ?></div>
    <?php endif; ?>

    <?php if ($success): ?>
      <div class="alert alert-success" role="status"><?= e($success) ?> <a href="login.php">Login sekarang</a></div>
    <?php endif; ?>

    <form action="register.php" method="POST">
      <?= csrf_field() ?>

      <div class="field">
        <label for="username">Username</label>
        <span id="username-hint" class="hint">3–30 karakter (huruf, angka, underscore).</span>
        <input
          type="text"
          id="username"
          name="username"
          value="<?= e($username) ?>"
          pattern="[a-zA-Z0-9_]{3,30}"
          autocomplete="username"
          autocorrect="off"
          autocapitalize="none"
          spellcheck="false"
          aria-describedby="username-hint"
          required
        >
        <div class="error-msg">Gunakan 3–30 karakter huruf, angka, atau underscore.</div>
      </div>

      <div class="field">
        <label for="full_name">Nama Lengkap</label>
        <input type="text" id="full_name" name="full_name" value="<?= e($fullName) ?>" autocomplete="name" required>
      </div>

      <div class="field">
        <label for="email">Email</label>
        <span id="email-hint" class="hint">Format: nama@contoh.com</span>
        <input
          type="email"
          id="email"
          name="email"
          value="<?= e($email) ?>"
          autocomplete="email"
          autocorrect="off"
          autocapitalize="none"
          spellcheck="false"
          aria-describedby="email-hint"
          required
        >
        <div class="error-msg">Masukkan alamat email yang valid.</div>
      </div>

      <div class="field">
        <label for="password">Password</label>
        <ul id="password-rules" class="rules-list">
          <li>Minimal 8 karakter</li>
          <li>Mengandung huruf besar, huruf kecil, angka, dan simbol</li>
        </ul>
        <div class="password-row">
          <input
            type="password"
            id="password"
            name="password"
            autocomplete="new-password"
            minlength="8"
            pattern="(?=.*\d)(?=.*[a-z])(?=.*[A-Z])(?=.*[\W_]).{8,}"
            aria-describedby="password-rules"
            required
          >
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-toggle-password="password"
            aria-pressed="false"
            aria-label="Tampilkan atau sembunyikan password"
          >Tampilkan</button>
        </div>
      </div>

      <button type="submit" class="btn btn-primary">Daftar</button>
    </form>
  </section>
</main>

<?php require __DIR__ . '/partials/footer.php'; ?>
