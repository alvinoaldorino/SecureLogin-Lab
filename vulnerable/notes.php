<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';
$user = require_login();
$pdo = get_db();

$error = '';
$success = '';
$debugSql = '';

// V7 (RENTAN - IDOR): Menghapus catatan siapa saja tanpa cek kepemilikan user_id.
if (isset($_GET['delete_id'])) {
    $deleteId = (int)$_GET['delete_id'];
    $pdo->exec("DELETE FROM notes WHERE id = $deleteId");
    $success = "Catatan #$deleteId dihapus (tanpa cek kepemilikan).";
}

// F4 + V2 (Stored XSS) + V4 (Tanpa CSRF Token)
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $title = trim($_POST['title'] ?? '');
    $content = trim($_POST['content'] ?? '');
    $isPrivate = isset($_POST['is_private']) ? 1 : 0;

    if ($title === '' || $content === '') {
        $error = 'Judul dan isi catatan wajib diisi.';
    } else {
        $stmt = $pdo->prepare("INSERT INTO notes (user_id, title, content, is_private) VALUES (?, ?, ?, ?)");
        $stmt->execute([$user['id'], $title, $content, $isPrivate]);
        $success = 'Catatan berhasil ditambahkan.';
    }
}

// V7 (RENTAN - IDOR): Melihat detail catatan siapa saja (termasuk privat) via ?view_id=
$viewedNote = null;
if (isset($_GET['view_id'])) {
    $viewId = (int)$_GET['view_id'];
    $viewedNote = $pdo->query(
        "SELECT n.*, u.username FROM notes n JOIN users u ON n.user_id = u.id WHERE n.id = $viewId"
    )->fetch();
}

// F5 + V1 (SQL Injection pada pencarian) + V2 (Reflected XSS)
$q = $_GET['q'] ?? '';
$notes = [];
$userId = (int)$user['id'];

try {
    if ($q !== '') {
        $sql = "SELECT n.id, n.user_id, n.title, n.content, n.is_private, n.created_at, u.username FROM notes n JOIN users u ON n.user_id = u.id WHERE (n.is_private = 0 OR n.user_id = $userId) AND n.title LIKE '%$q%' OR (n.is_private = 0 OR n.user_id = $userId) AND n.content LIKE '%$q%' ORDER BY n.id DESC";
        $debugSql = $sql;
        $notes = $pdo->query($sql)->fetchAll();
    } else {
        $sql = "SELECT n.id, n.user_id, n.title, n.content, n.is_private, n.created_at, u.username
                FROM notes n
                JOIN users u ON n.user_id = u.id
                WHERE n.is_private = 0 OR n.user_id = $userId
                ORDER BY n.id DESC";
        $notes = $pdo->query($sql)->fetchAll();
    }
} catch (Throwable $e) {
    $error = 'SQL Error: ' . $e->getMessage();
}

$pageTitle = 'Catatan & Pencarian — Vulnerable Lab';
$activePage = 'notes';
require __DIR__ . '/partials/header.php';
?>

<main class="container">
  <?php if ($error): ?>
    <div class="alert alert-error" role="alert">
      <?= htmlspecialchars($error) ?>
      <?php if ($debugSql): ?>
        <div style="margin-top:0.5rem;"><code><?= htmlspecialchars($debugSql) ?></code></div>
      <?php endif; ?>
    </div>
  <?php endif; ?>

  <?php if ($success): ?>
    <div class="alert alert-success" role="status"><?= htmlspecialchars($success) ?></div>
  <?php endif; ?>

  <?php if ($viewedNote): ?>
    <section class="card" style="border-color: #f59e0b; background: #fffbeb;">
      <h2>Detail Catatan #<?= (int)$viewedNote['id'] ?> (IDOR View)</h2>
      <p class="note-meta">
        <span>Pemilik: <strong><?= $viewedNote['username'] ?></strong> (User ID: <?= (int)$viewedNote['user_id'] ?>)</span>
        <span><?= $viewedNote['is_private'] ? '<span class="badge badge-private">Privat</span>' : '<span class="badge">Publik</span>' ?></span>
      </p>
      <h3><?= $viewedNote['title'] ?></h3>
      <p><?= nl2br($viewedNote['content']) ?></p>
      <a class="btn btn-secondary btn-sm" href="notes.php">Tutup Detail</a>
    </section>
  <?php endif; ?>

  <div class="grid-2">
    <section class="card">
      <h2>Tambah Catatan / Komentar (F4)</h2>
      <p class="hint">Input tidak di-escape saat ditampilkan (Stored XSS - V2) dan form tidak memakai CSRF token (V4).</p>
      <form action="notes.php" method="POST">
        <div class="field">
          <label for="title">Judul Catatan</label>
          <input type="text" id="title" name="title" required>
        </div>

        <div class="field">
          <label for="content">Isi Catatan / Komentar</label>
          <textarea id="content" name="content" required></textarea>
        </div>

        <div class="checkbox-row">
          <input type="checkbox" id="is_private" name="is_private" value="1">
          <label for="is_private">Tandai sebagai catatan privat</label>
        </div>

        <button type="submit" class="btn btn-primary">Simpan Catatan</button>
      </form>
    </section>

    <section class="card">
      <h2>Pencarian Catatan (F5)</h2>
      <p class="hint">Rentan SQL Injection (V1) dan Reflected XSS (V2) pada parameter <code>?q=</code>.</p>
      <search>
        <form action="notes.php" method="GET">
          <div class="field">
            <label for="q">Kata Kunci Pencarian</label>
            <div class="search-row">
              <input type="search" id="q" name="q" value="<?= htmlspecialchars($q) ?>" placeholder="Cari judul atau isi...">
              <button type="submit" class="btn btn-primary">Cari</button>
              <?php if ($q !== ''): ?>
                <a class="btn btn-secondary" href="notes.php">Reset</a>
              <?php endif; ?>
            </div>
          </div>
        </form>
      </search>

      <?php if ($q !== ''): ?>
        <div class="alert alert-warn">
          <!-- V2 (RENTAN - Reflected XSS): $q dicetak mentah tanpa htmlspecialchars -->
          Hasil pencarian untuk: <strong><?= $q ?></strong>
        </div>
      <?php endif; ?>

      <details class="lab-hint">
        <summary>Contoh Uji Lab (V1, V2, V7)</summary>
        <ul style="padding-left:1.2rem; margin-bottom:0;">
          <li><strong>V1 SQLi (Dump users):</strong> <code>' UNION SELECT id, 1, username, password_hash, 0, created_at, role FROM users -- </code></li>
          <li><strong>V2 Reflected XSS:</strong> <code>&lt;script&gt;alert('Reflected XSS')&lt;/script&gt;</code></li>
          <li><strong>V2 Stored XSS:</strong> Isi komentar dengan <code>&lt;img src=x onerror="alert(document.cookie)"&gt;</code></li>
          <li><strong>V7 IDOR Catatan Privat Admin:</strong> Buka <a href="notes.php?view_id=1"><code>notes.php?view_id=1</code></a></li>
        </ul>
      </details>
    </section>
  </div>

  <section class="card">
    <h2>Daftar Catatan (<?= count($notes) ?>)</h2>
    <?php if (empty($notes)): ?>
      <p class="hint">Tidak ada catatan yang cocok.</p>
    <?php else: ?>
      <?php foreach ($notes as $note): ?>
        <article class="note-item">
          <div class="note-meta">
            <span>
              <strong>#<?= (int)$note['id'] ?></strong> oleh <strong><?= $note['username'] ?></strong>
              <?php if ((int)$note['is_private'] === 1): ?>
                <span class="badge badge-private">Privat</span>
              <?php endif; ?>
            </span>
            <span><?= htmlspecialchars((string)$note['created_at']) ?></span>
          </div>
          <!-- V2 (RENTAN - Stored XSS): title dan content dicetak mentah -->
          <h3 style="margin:0 0 0.4rem;"><?= $note['title'] ?></h3>
          <p style="margin:0 0 0.75rem;"><?= nl2br((string)$note['content']) ?></p>
          <div style="display:flex; gap:0.5rem;">
            <a class="btn btn-secondary btn-sm" href="notes.php?view_id=<?= (int)$note['id'] ?>">Detail</a>
            <a class="btn btn-secondary btn-sm" href="notes.php?delete_id=<?= (int)$note['id'] ?>">Hapus</a>
          </div>
        </article>
      <?php endforeach; ?>
    <?php endif; ?>
  </section>
</main>

<?php require __DIR__ . '/partials/footer.php'; ?>
