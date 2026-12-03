<?php
declare(strict_types=1);

$pageTitle = $pageTitle ?? APP_NAME;
$activePage = $activePage ?? '';
$authUser = current_user();
$cspNonce = get_csp_nonce();
?>
<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title><?= e($pageTitle) ?></title>
  <link rel="stylesheet" href="assets/style.css">
  <script nonce="<?= e($cspNonce) ?>" src="assets/app.js" defer></script>
</head>
<body>
  <div class="lab-banner" role="status">
    <span>Mode Aman</span>
    Versi Secure — Dilengkapi Prepared Statements, Output Escaping + CSP, Bcrypt, CSRF Token, Cookie Hardening, Rate Limiting &amp; Ownership Check.
  </div>

  <header class="topbar">
    <div class="topbar-inner">
      <a class="brand" href="<?= $authUser ? 'dashboard.php' : 'login.php' ?>">
        SecureLogin Lab
        <span class="mode-pill">Secure</span>
      </a>
      <nav class="nav" aria-label="Navigasi utama">
        <?php if ($authUser): ?>
          <a href="dashboard.php" <?= $activePage === 'dashboard' ? 'aria-current="page"' : '' ?>>Dashboard</a>
          <a href="notes.php" <?= $activePage === 'notes' ? 'aria-current="page"' : '' ?>>Catatan &amp; Cari</a>
          <a href="profile.php" <?= $activePage === 'profile' ? 'aria-current="page"' : '' ?>>Profil</a>
          <form class="inline-form" action="logout.php" method="POST">
            <?= csrf_field() ?>
            <button type="submit" class="nav-logout-btn">Logout (<?= e($authUser['username']) ?>)</button>
          </form>
        <?php else: ?>
          <a href="login.php" <?= $activePage === 'login' ? 'aria-current="page"' : '' ?>>Login</a>
          <a href="register.php" <?= $activePage === 'register' ? 'aria-current="page"' : '' ?>>Register</a>
        <?php endif; ?>
      </nav>
    </div>
  </header>
