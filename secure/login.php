<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';

if (current_user()) {
    header('Location: dashboard.php');
    exit;
}

$error = '';
$usernameInput = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $usernameInput = trim($_POST['username'] ?? '');
    $passwordInput = $_POST['password'] ?? '';
    $pdo = get_db();
    $ip = get_client_ip();

    if ($usernameInput === '' || $passwordInput === '') {
        $error = 'Username dan password wajib diisi.';
    } else {
        // V6 (AMAN): Cek rate limit / lockout sementara sebelum memproses autentikasi
        $lockedRemaining = get_lockout_remaining($pdo, $usernameInput, $ip);
        if ($lockedRemaining > 0) {
            http_response_code(429);
            $error = "Terlalu banyak percobaan login gagal. Coba lagi dalam {$lockedRemaining} detik.";
        } else {
            // V1 (AMAN): Prepared statement mencegah SQL Injection
            $stmt = $pdo->prepare("SELECT id, username, password_hash, role FROM users WHERE username = ? LIMIT 1");
            $stmt->execute([$usernameInput]);
            $user = $stmt->fetch();

            // V3 (AMAN): Verifikasi password menggunakan password_verify() terhadap bcrypt hash + salt
            if ($user && password_verify($passwordInput, $user['password_hash'])) {
                clear_login_attempts($pdo, $usernameInput, $ip);

                // V5 (AMAN): Regenerasi session ID & rotasi CSRF token untuk mencegah Session Fixation
                session_regenerate_id(true);
                $_SESSION['user_id'] = (int)$user['id'];
                $_SESSION['username'] = $user['username'];
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                header('Location: dashboard.php');
                exit;
            } else {
                $remainingAttempts = record_failed_login($pdo, $usernameInput, $ip);
                if ($remainingAttempts === 0) {
                    http_response_code(429);
                    $error = 'Terlalu banyak percobaan login gagal. Akun dikunci sementara selama 5 menit.';
                } else {
                    $error = "Username atau password salah. Sisa percobaan: {$remainingAttempts}.";
                }
            }
        }
    }
}

$pageTitle = 'Login — Secure Lab';
$activePage = 'login';
require __DIR__ . '/partials/header.php';
?>

<main class="container-narrow">
  <section class="card">
    <h1>Login (Versi Secure)</h1>
    <p class="hint">Dilindungi dengan Prepared Statements (V1), Bcrypt (V3), Anti-CSRF Token (V4), Cookie Hardening (V5), dan Rate Limiting (V6).</p>

    <?php if ($error): ?>
      <div class="alert alert-error" role="alert"><?= e($error) ?></div>
    <?php endif; ?>

    <form action="login.php" method="POST">
      <?= csrf_field() ?>

      <div class="field">
        <label for="username">Username</label>
        <input
          type="text"
          id="username"
          name="username"
          value="<?= e($usernameInput) ?>"
          autocomplete="username"
          autocorrect="off"
          autocapitalize="none"
          spellcheck="false"
          required
        >
        <div id="username-error" class="error-msg">Username wajib diisi.</div>
      </div>

      <div class="field">
        <label for="password">Password</label>
        <div class="password-row">
          <input
            type="password"
            id="password"
            name="password"
            autocomplete="current-password"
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

      <button type="submit" class="btn btn-primary">Masuk</button>
    </form>

    <p class="footer-link">
      Belum punya akun? <a href="register.php">Daftar di sini</a>
    </p>
  </section>
</main>

<?php require __DIR__ . '/partials/footer.php'; ?>
