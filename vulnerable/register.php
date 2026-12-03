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
    $username = trim($_POST['username'] ?? '');
    $fullName = trim($_POST['full_name'] ?? '');
    $email = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';

    if ($username === '' || $fullName === '' || $email === '' || $password === '') {
        $error = 'Semua kolom wajib diisi.';
    } else {
        $pdo = get_db();
        $check = $pdo->prepare("SELECT id FROM users WHERE username = ?");
        $check->execute([$username]);
        if ($check->fetch()) {
            $error = 'Username sudah terdaftar.';
        } else {
            // V3 (RENTAN): Menyimpan password dengan MD5 tanpa salt dan tanpa kompleksitas.
            $weakHash = md5($password);
            $stmt = $pdo->prepare("INSERT INTO users (username, full_name, email, password_hash, role) VALUES (?, ?, ?, ?, 'user')");
            $stmt->execute([$username, $fullName, $email, $weakHash]);
            $success = 'Registrasi berhasil! Silakan login.';
            $username = $fullName = $email = '';
        }
    }
}

$pageTitle = 'Register — Vulnerable Lab';
$activePage = 'register';
require __DIR__ . '/partials/header.php';
?>

<main class="container-narrow">
  <section class="card">
    <h1>Register (Versi Vulnerable)</h1>
    <p class="hint">Password disimpan menggunakan MD5 tanpa salt (V3) untuk demonstrasi kelemahan hash.</p>

    <?php if ($error): ?>
      <div class="alert alert-error" role="alert"><?= htmlspecialchars($error) ?></div>
    <?php endif; ?>

    <?php if ($success): ?>
      <div class="alert alert-success" role="status"><?= htmlspecialchars($success) ?> <a href="login.php">Login sekarang</a></div>
    <?php endif; ?>

    <form action="register.php" method="POST">
      <div class="field">
        <label for="username">Username</label>
        <input type="text" id="username" name="username" value="<?= htmlspecialchars($username) ?>" autocomplete="username" autocorrect="off" autocapitalize="none" spellcheck="false" required>
      </div>

      <div class="field">
        <label for="full_name">Nama Lengkap</label>
        <input type="text" id="full_name" name="full_name" value="<?= htmlspecialchars($fullName) ?>" autocomplete="name" required>
      </div>

      <div class="field">
        <label for="email">Email</label>
        <input type="email" id="email" name="email" value="<?= htmlspecialchars($email) ?>" autocomplete="email" autocorrect="off" autocapitalize="none" spellcheck="false" required>
      </div>

      <div class="field">
        <label for="password">Password</label>
        <input type="password" id="password" name="password" autocomplete="new-password" required>
      </div>

      <button type="submit" class="btn btn-primary">Daftar</button>
    </form>
  </section>
</main>

<?php require __DIR__ . '/partials/footer.php'; ?>
