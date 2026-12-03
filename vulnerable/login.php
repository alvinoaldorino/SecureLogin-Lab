<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';

if (current_user()) {
    header('Location: dashboard.php');
    exit;
}

$error = '';
$debugSql = '';
$usernameInput = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $usernameInput = $_POST['username'] ?? '';
    $passwordInput = $_POST['password'] ?? '';

    $pdo = get_db();

    // V3 (RENTAN): MD5 tanpa salt.
    $passwordHash = md5($passwordInput);

    // V1 (RENTAN): SQL Injection melalui string concatenation langsung.
    // V6 (RENTAN): Tidak ada rate limiting / brute-force lockout.
    $sql = "SELECT * FROM users WHERE username = '$usernameInput' AND password_hash = '$passwordHash' LIMIT 1";
    $debugSql = $sql;

    try {
        $row = $pdo->query($sql)->fetch();
        if ($row) {
            // V5 (RENTAN): Tidak memanggil session_regenerate_id(true).
            $_SESSION['user_id'] = (int)$row['id'];
            $_SESSION['username'] = $row['username'];
            header('Location: dashboard.php');
            exit;
        } else {
            $error = 'Username atau password salah.';
        }
    } catch (Throwable $e) {
        // Sengaja menampilkan pesan error SQL untuk memudahkan observasi lab
        $error = 'Query error: ' . $e->getMessage();
    }
}

$pageTitle = 'Login — Vulnerable Lab';
$activePage = 'login';
require __DIR__ . '/partials/header.php';
?>

<main class="container-narrow">
  <section class="card">
    <h1>Login (Versi Vulnerable)</h1>
    <p class="hint">Masuk ke akun SecureLogin Lab. Halaman ini sengaja rentan terhadap SQL Injection (V1), Weak Hash (V3), Insecure Cookie (V5), dan Brute Force (V6).</p>

    <?php if ($error): ?>
      <div class="alert alert-error" role="alert">
        <?= htmlspecialchars($error) ?>
        <?php if ($debugSql): ?>
          <div style="margin-top:0.5rem;"><code><?= htmlspecialchars($debugSql) ?></code></div>
        <?php endif; ?>
      </div>
    <?php endif; ?>

    <form action="login.php" method="POST">
      <div class="field">
        <label for="username">Username</label>
        <input
          type="text"
          id="username"
          name="username"
          value="<?= htmlspecialchars($usernameInput) ?>"
          autocomplete="username"
          autocorrect="off"
          autocapitalize="none"
          spellcheck="false"
          required
        >
      </div>

      <div class="field">
        <label for="password">Password</label>
        <input
          type="password"
          id="password"
          name="password"
          autocomplete="current-password"
          required
        >
      </div>

      <button type="submit" class="btn btn-primary">Masuk</button>
    </form>

    <p style="margin-top:1.25rem; margin-bottom:0;">
      Belum punya akun? <a href="register.php">Daftar di sini</a>
    </p>

    <details class="lab-hint">
      <summary>Catatan Lab (Akun Demo &amp; Uji SQLi V1)</summary>
      <p style="margin-bottom:0.5rem;">Akun demo bawaan:</p>
      <ul style="margin-top:0; padding-left:1.2rem;">
        <li><code>alice</code> / <code>Password123!</code> (user)</li>
        <li><code>bob</code> / <code>BobSecret456!</code> (user)</li>
        <li><code>admin</code> / <code>AdminLab#2026</code> (admin)</li>
      </ul>
      <p style="margin-bottom:0;">Contoh payload SQLi di Username: <code>' OR '1'='1' -- </code> atau <code>alice' -- </code> (dengan spasi di akhir <code>-- </code>).</p>
    </details>
  </section>
</main>

<?php require __DIR__ . '/partials/footer.php'; ?>
