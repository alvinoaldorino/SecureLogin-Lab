<?php
declare(strict_types=1);

$pageTitle = $pageTitle ?? APP_NAME;
$activePage = $activePage ?? '';
$authUser = current_user();
?>
<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title><?= htmlspecialchars($pageTitle) ?></title>
  <link rel="stylesheet" href="assets/style.css">
</head>
<body>
  <div class="lab-banner" role="alert">
    <span>Mode Rentan</span>
    Aplikasi ini sengaja rentan, hanya untuk belajar (Localhost / Lab Only).
  </div>

  <header class="topbar">
    <div class="topbar-inner">
      <a class="brand" href="<?= $authUser ? 'dashboard.php' : 'login.php' ?>">
        SecureLogin Lab
        <span class="mode-pill">Vulnerable</span>
      </a>
      <nav class="nav" aria-label="Navigasi utama">
        <?php if ($authUser): ?>
          <a href="dashboard.php" <?= $activePage === 'dashboard' ? 'aria-current="page"' : '' ?>>Dashboard</a>
          <a href="notes.php" <?= $activePage === 'notes' ? 'aria-current="page"' : '' ?>>Catatan &amp; Cari</a>
          <a href="profile.php?id=<?= (int)$authUser['id'] ?>" <?= $activePage === 'profile' ? 'aria-current="page"' : '' ?>>Profil</a>
          <a class="nav-danger" href="logout.php">Logout (<?= $authUser['username'] ?>)</a>
        <?php else: ?>
          <a href="login.php" <?= $activePage === 'login' ? 'aria-current="page"' : '' ?>>Login</a>
          <a href="register.php" <?= $activePage === 'register' ? 'aria-current="page"' : '' ?>>Register</a>
        <?php endif; ?>
      </nav>
    </div>
  </header>
