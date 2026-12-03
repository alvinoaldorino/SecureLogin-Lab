<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';
$user = require_login();
$pdo = get_db();

$error = '';
$success = '';
$userId = (int)$user['id'];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();
    $action = $_POST['action'] ?? 'create';

    if ($action === 'delete') {
        $deleteId = filter_input(INPUT_POST, 'delete_id', FILTER_VALIDATE_INT);
        if (!$deleteId) {
            $error = 'ID catatan tidak valid.';
        } else {
            // V7 (AMAN): Pastikan catatan ada dan dimiliki oleh user yang sedang login.
            $check = $pdo->prepare("SELECT user_id FROM notes WHERE id = ?");
            $check->execute([$deleteId]);
            $noteRow = $check->fetch();

            if (!$noteRow) {
                http_response_code(404);
                $error = 'Catatan tidak ditemukan.';
            } elseif ((int)$noteRow['user_id'] !== $userId) {
                http_response_code(403);
                $error = '403 Forbidden: Anda tidak berhak menghapus catatan milik pengguna lain.';
            } else {
                $del = $pdo->prepare("DELETE FROM notes WHERE id = ? AND user_id = ?");
                $del->execute([$deleteId, $userId]);
                $success = 'Catatan berhasil dihapus.';
            }
        }
    } else {
        $title = trim($_POST['title'] ?? '');
        $content = trim($_POST['content'] ?? '');
        $isPrivate = isset($_POST['is_private']) ? 1 : 0;

        if ($title === '' || $content === '') {
            $error = 'Judul dan isi catatan wajib diisi.';
        } elseif (mb_strlen($title) > 150) {
            $error = 'Judul catatan maksimal 150 karakter.';
        } else {
            $stmt = $pdo->prepare("INSERT INTO notes (user_id, title, content, is_private) VALUES (?, ?, ?, ?)");
            $stmt->execute([$userId, $title, $content, $isPrivate]);
            $success = 'Catatan berhasil disimpan dengan aman.';
        }
    }
}

// V7 (AMAN): Cek kepemilikan saat melihat detail catatan privat
$viewedNote = null;
if (isset($_GET['view_id'])) {
    $viewId = filter_input(INPUT_GET, 'view_id', FILTER_VALIDATE_INT);
    if (!$viewId) {
        http_response_code(400);
        $error = 'ID catatan tidak valid.';
    } else {
        $stmt = $pdo->prepare("SELECT n.*, u.username FROM notes n JOIN users u ON n.user_id = u.id WHERE n.id = ?");
        $stmt->execute([$viewId]);
        $candidate = $stmt->fetch();

        if (!$candidate) {
            http_response_code(404);
            $error = 'Catatan tidak ditemukan.';
        } elseif ((int)$candidate['is_private'] === 1 && (int)$candidate['user_id'] !== $userId) {
            http_response_code(403);
            $error = '403 Forbidden: Anda tidak memiliki izin untuk melihat catatan privat milik pengguna lain.';
        } else {
            $viewedNote = $candidate;
        }
    }
}

// F5 + V1 (AMAN): Pencarian memakai prepared statement LIKE
$q = trim($_GET['q'] ?? '');
if ($q !== '') {
    $like = '%' . $q . '%';
    $stmt = $pdo->prepare(
        "SELECT n.id, n.user_id, n.title, n.content, n.is_private, n.created_at, u.username
         FROM notes n
         JOIN users u ON n.user_id = u.id
         WHERE (n.is_private = 0 OR n.user_id = ?)
           AND (n.title LIKE ? OR n.content LIKE ?)
         ORDER BY n.id DESC"
    );
    $stmt->execute([$userId, $like, $like]);
    $notes = $stmt->fetchAll();
} else {
    $stmt = $pdo->prepare(
        "SELECT n.id, n.user_id, n.title, n.content, n.is_private, n.created_at, u.username
         FROM notes n
         JOIN users u ON n.user_id = u.id
         WHERE n.is_private = 0 OR n.user_id = ?
         ORDER BY n.id DESC"
    );
    $stmt->execute([$userId]);
    $notes = $stmt->fetchAll();
}

$pageTitle = 'Catatan & Pencarian — Secure Lab';
$activePage = 'notes';
require __DIR__ . '/partials/header.php';
?>

<main class="container">
  <?php if ($error): ?>
    <div class="alert alert-error" role="alert"><?= e($error) ?></div>
  <?php endif; ?>

  <?php if ($success): ?>
    <div class="alert alert-success" role="status"><?= e($success) ?></div>
  <?php endif; ?>

  <?php if ($viewedNote): ?>
    <section class="card note-detail">
      <h2>Detail Catatan #<?= (int)$viewedNote['id'] ?></h2>
      <p class="note-meta">
        <span>Pemilik: <strong><?= e($viewedNote['username']) ?></strong></span>
        <span>
          <?php if ((int)$viewedNote['is_private'] === 1): ?>
            <span class="badge badge-private">Privat</span>
          <?php else: ?>
            <span class="badge">Publik</span>
          <?php endif; ?>
        </span>
      </p>
      <h3><?= e($viewedNote['title']) ?></h3>
      <p><?= nl2br(e($viewedNote['content'])) ?></p>
      <a class="btn btn-secondary btn-sm" href="notes.php">Tutup Detail</a>
    </section>
  <?php endif; ?>

  <div class="grid-2">
    <section class="card">
      <h2>Tambah Catatan / Komentar (F4)</h2>
      <p class="hint">Dilindungi CSRF token (V4) dan output encoding <code>htmlspecialchars()</code> + CSP (V2).</p>
      <form action="notes.php" method="POST">
        <?= csrf_field() ?>
        <input type="hidden" name="action" value="create">

        <div class="field">
          <label for="title">Judul Catatan</label>
          <input type="text" id="title" name="title" maxlength="150" required>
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
      <p class="hint">Menggunakan prepared statement (V1) dan escaping output kata kunci (V2).</p>
      <search>
        <form action="notes.php" method="GET">
          <div class="field">
            <label for="q">Kata Kunci Pencarian</label>
            <div class="search-row">
              <input type="search" id="q" name="q" value="<?= e($q) ?>" placeholder="Cari judul atau isi...">
              <button type="submit" class="btn btn-primary">Cari</button>
              <?php if ($q !== ''): ?>
                <a class="btn btn-secondary" href="notes.php">Reset</a>
              <?php endif; ?>
            </div>
          </div>
        </form>
      </search>

      <?php if ($q !== ''): ?>
        <div class="alert alert-info">
          Hasil pencarian untuk: <strong><?= e($q) ?></strong>
        </div>
      <?php endif; ?>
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
              <strong>#<?= (int)$note['id'] ?></strong> oleh <strong><?= e($note['username']) ?></strong>
              <?php if ((int)$note['is_private'] === 1): ?>
                <span class="badge badge-private">Privat</span>
              <?php endif; ?>
            </span>
            <span><?= e($note['created_at']) ?></span>
          </div>
          <h3 class="note-title"><?= e($note['title']) ?></h3>
          <p class="note-body"><?= nl2br(e($note['content'])) ?></p>
          <div class="btn-row">
            <a class="btn btn-secondary btn-sm" href="notes.php?view_id=<?= (int)$note['id'] ?>">Detail</a>
            <?php if ((int)$note['user_id'] === $userId): ?>
              <form class="inline-form" action="notes.php" method="POST">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="delete">
                <input type="hidden" name="delete_id" value="<?= (int)$note['id'] ?>">
                <button type="submit" class="btn btn-danger-outline btn-sm">Hapus</button>
              </form>
            <?php endif; ?>
          </div>
        </article>
      <?php endforeach; ?>
    <?php endif; ?>
  </section>
</main>

<?php require __DIR__ . '/partials/footer.php'; ?>
