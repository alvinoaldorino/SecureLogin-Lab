<?php
declare(strict_types=1);

/**
 * Skrip verifikasi otomatis untuk SecureLogin Lab.
 * Menjalankan server sementara di port 18001 (vulnerable) dan 18002 (secure),
 * menguji fitur F1-F6 serta kerentanan V1-V7 (eksploitasi di vulnerable vs mitigasi di secure).
 */

$root = __DIR__;
$vulnDir = $root . DIRECTORY_SEPARATOR . 'vulnerable';
$secDir  = $root . DIRECTORY_SEPARATOR . 'secure';

// Bersihkan SQLite lama agar uji berjalan dari kondisi seed bersih
foreach ([$vulnDir . '/storage/vulnerable.sqlite', $secDir . '/storage/secure.sqlite'] as $dbFile) {
    if (file_exists($dbFile)) {
        unlink($dbFile);
    }
}

function start_server(string $docRoot, int $port)
{
    $cmd = sprintf('php -S 127.0.0.1:%d -t %s', $port, escapeshellarg($docRoot));
    $nullSink = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['file', $nullSink, 'w'],
        2 => ['file', $nullSink, 'w'],
    ];
    $proc = proc_open($cmd, $descriptors, $pipes, null, null, ['bypass_shell' => true]);
    if (!is_resource($proc)) {
        fwrite(STDERR, "Gagal menyalakan server di port $port\n");
        exit(1);
    }

    // Tunggu server siap
    $ready = false;
    for ($i = 0; $i < 30; $i++) {
        $conn = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
        if ($conn) {
            fclose($conn);
            $ready = true;
            break;
        }
        usleep(100000);
    }
    if (!$ready) {
        stop_server($proc);
        fwrite(STDERR, "Timeout menunggu port $port\n");
        exit(1);
    }
    return $proc;
}

function stop_server($proc): void
{
    if (!is_resource($proc)) {
        return;
    }
    $status = proc_get_status($proc);
    if (!empty($status['pid']) && PHP_OS_FAMILY === 'Windows') {
        @exec('taskkill /F /T /PID ' . (int)$status['pid'] . ' >NUL 2>&1');
    }
    @proc_terminate($proc);
    @proc_close($proc);
}

function http_req(string $url, string $method = 'GET', array $post = [], string $cookieFile = ''): array
{
    $ch = curl_init($url);
    $headers = [];
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
    curl_setopt($ch, CURLOPT_TIMEOUT, 10);
    curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 5);
    curl_setopt($ch, CURLOPT_HEADERFUNCTION, function ($curl, $headerLine) use (&$headers) {
        $headers[] = trim($headerLine);
        return strlen($headerLine);
    });
    if ($cookieFile !== '') {
        curl_setopt($ch, CURLOPT_COOKIEJAR, $cookieFile);
        curl_setopt($ch, CURLOPT_COOKIEFILE, $cookieFile);
    }
    if ($method === 'POST') {
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($post));
    }
    $body = curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);

    return ['status' => $status, 'headers' => $headers, 'body' => (string)$body];
}

function extract_csrf(string $html): string
{
    if (preg_match('/name="csrf_token"\s+value="([a-f0-9]+)"/i', $html, $m)) {
        return $m[1];
    }
    return '';
}

function find_set_cookies(array $headers): array
{
    $out = [];
    foreach ($headers as $h) {
        if (stripos($h, 'Set-Cookie:') === 0) {
            $out[] = $h;
        }
    }
    return $out;
}

$passed = 0;
$failed = 0;

function assert_test(string $name, bool $condition, string $detail = ''): void
{
    global $passed, $failed;
    if ($condition) {
        $passed++;
        echo "[PASS] $name\n";
    } else {
        $failed++;
        echo "[FAIL] $name" . ($detail ? " — $detail" : '') . "\n";
    }
}

$vulnProc = start_server($vulnDir, 18001);
$secProc  = start_server($secDir, 18002);

$cookieVuln1 = tempnam(sys_get_temp_dir(), 'ckv1_');
$cookieVuln2 = tempnam(sys_get_temp_dir(), 'ckv2_');
$cookieSec1  = tempnam(sys_get_temp_dir(), 'cks1_');
$cookieSec2  = tempnam(sys_get_temp_dir(), 'cks2_');

try {
    $vulnBase = 'http://127.0.0.1:18001';
    $secBase  = 'http://127.0.0.1:18002';

    // 0. Banner check (PRD Req 7.2)
    $r = http_req("$vulnBase/login.php", 'GET', [], $cookieVuln1);
    assert_test('PRD: Banner peringatan tampil di versi vulnerable', str_contains($r['body'], 'Aplikasi ini sengaja rentan, hanya untuk belajar'));

    // 1. V1: SQL Injection Login Bypass
    $r = http_req("$vulnBase/login.php", 'POST', ['username' => "admin' -- ", 'password' => 'wrong'], $cookieVuln1);
    assert_test('V1 (Vulnerable): SQLi auth bypass berhasil login ke admin', $r['status'] === 302);
    $dashVuln = http_req("$vulnBase/dashboard.php", 'GET', [], $cookieVuln1);
    assert_test('V1 (Vulnerable): Sesi SQLi masuk sebagai admin', str_contains($dashVuln['body'], 'Administrator Lab'));

    $secLoginGet = http_req("$secBase/login.php", 'GET', [], $cookieSec1);
    $csrf = extract_csrf($secLoginGet['body']);
    $r = http_req("$secBase/login.php", 'POST', ['csrf_token' => $csrf, 'username' => "admin' -- ", 'password' => 'wrong'], $cookieSec1);
    assert_test('V1 (Secure): SQLi auth bypass ditolak', $r['status'] === 200 && str_contains($r['body'], 'Username atau password salah'));

    // 2. Login normal sebagai alice pada kedua versi + cek V5 cookie flags
    $rVulnPre = http_req("$vulnBase/login.php", 'GET', [], $cookieVuln2);
    $preCookies = find_set_cookies($rVulnPre['headers']);
    $rVulnLogin = http_req("$vulnBase/login.php", 'POST', ['username' => 'alice', 'password' => 'Password123!'], $cookieVuln2);
    assert_test('F2 (Vulnerable): Login normal alice berhasil', $rVulnLogin['status'] === 302);
    $vulnCookieBlob = implode(' | ', $preCookies);
    assert_test('V5 (Vulnerable): Cookie tidak punya HttpOnly', stripos($vulnCookieBlob, 'httponly') === false);

    $rSecPre = http_req("$secBase/login.php", 'GET', [], $cookieSec2);
    $secPreCookies = find_set_cookies($rSecPre['headers']);
    $csrfSec = extract_csrf($rSecPre['body']);
    $rSecLogin = http_req("$secBase/login.php", 'POST', ['csrf_token' => $csrfSec, 'username' => 'alice', 'password' => 'Password123!'], $cookieSec2);
    $secPostCookies = find_set_cookies($rSecLogin['headers']);
    assert_test('F2 (Secure): Login normal alice berhasil', $rSecLogin['status'] === 302);
    assert_test('V5 (Secure): Cookie memakai HttpOnly dan SameSite=Strict',
        stripos(implode(' ', $secPreCookies), 'httponly') !== false && stripos(implode(' ', $secPreCookies), 'samesite=strict') !== false
    );
    assert_test('V5 (Secure): Session ID diregenerasi saat login', !empty($secPostCookies));

    // 3. V1 Search SQLi + V2 Reflected & Stored XSS + CSP
    $sqliSearch = urlencode("' UNION SELECT id, 1, username, password_hash, 0, created_at, role FROM users -- ");
    $r = http_req("$vulnBase/notes.php?q=$sqliSearch", 'GET', [], $cookieVuln2);
    assert_test('V1 (Vulnerable): Search UNION SQLi membocorkan hash MD5 admin', str_contains($r['body'], md5('AdminLab#2026')));

    $r = http_req("$secBase/notes.php?q=$sqliSearch", 'GET', [], $cookieSec2);
    assert_test('V1 (Secure): Search UNION SQLi tidak membocorkan data user', !str_contains($r['body'], '$2y$') && !str_contains($r['body'], 'AdminLab'));

    $xssPayload = "<script>alert('XSS_LAB')</script>";
    $r = http_req("$vulnBase/notes.php?q=" . urlencode($xssPayload), 'GET', [], $cookieVuln2);
    assert_test('V2 (Vulnerable): Reflected XSS tidak di-escape', str_contains($r['body'], "<strong>$xssPayload</strong>"));

    $r = http_req("$secBase/notes.php?q=" . urlencode($xssPayload), 'GET', [], $cookieSec2);
    assert_test('V2 (Secure): Reflected XSS di-escape & ada header CSP',
        !str_contains($r['body'], "<strong>$xssPayload</strong>")
        && str_contains($r['body'], '&lt;script&gt;')
        && stripos(implode("\n", $r['headers']), 'Content-Security-Policy:') !== false
    );

    // Stored XSS test
    http_req("$vulnBase/notes.php", 'POST', ['title' => 'XSS Note', 'content' => '<img src=x onerror=alert(1)>'], $cookieVuln2);
    $r = http_req("$vulnBase/notes.php", 'GET', [], $cookieVuln2);
    assert_test('V2 (Vulnerable): Stored XSS tersimpan dan dirender mentah', str_contains($r['body'], '<img src=x onerror=alert(1)>'));

    $secNotesPage = http_req("$secBase/notes.php", 'GET', [], $cookieSec2);
    $csrfSec = extract_csrf($secNotesPage['body']);
    http_req("$secBase/notes.php", 'POST', ['csrf_token' => $csrfSec, 'action' => 'create', 'title' => 'XSS Note', 'content' => '<img src=x onerror=alert(1)>'], $cookieSec2);
    $r = http_req("$secBase/notes.php", 'GET', [], $cookieSec2);
    assert_test('V2 (Secure): Stored XSS di-escape saat ditampilkan',
        !str_contains($r['body'], '<img src=x onerror=alert(1)>') && str_contains($r['body'], '&lt;img src=x onerror=alert(1)&gt;')
    );

    // 4. V4 CSRF
    $r = http_req("$vulnBase/profile.php?id=2", 'POST', ['id' => '2', 'full_name' => 'Alice CSRF', 'email' => 'csrf@evil.local'], $cookieVuln2);
    assert_test('V4 (Vulnerable): Update profil tanpa CSRF token berhasil', $r['status'] === 200 && str_contains($r['body'], 'berhasil diperbarui'));

    $r = http_req("$secBase/profile.php", 'POST', ['full_name' => 'Alice CSRF', 'email' => 'csrf@evil.local'], $cookieSec2);
    assert_test('V4 (Secure): Update profil tanpa CSRF token ditolak (HTTP 403)', $r['status'] === 403);

    // 5. V7 IDOR (profile & private note)
    $r = http_req("$vulnBase/profile.php?id=1", 'GET', [], $cookieVuln2);
    assert_test('V7 (Vulnerable): Alice bisa melihat profil admin via ?id=1', str_contains($r['body'], 'Administrator Lab'));
    $r = http_req("$vulnBase/notes.php?view_id=1", 'GET', [], $cookieVuln2);
    assert_test('V7 (Vulnerable): Alice bisa membaca catatan privat admin via ?view_id=1', str_contains($r['body'], 'FLAG{idor_private_note_exposed_2026}'));

    $r = http_req("$secBase/profile.php?id=1", 'GET', [], $cookieSec2);
    assert_test('V7 (Secure): Alice ditolak mengakses profil admin ?id=1 (HTTP 403)', $r['status'] === 403);
    $r = http_req("$secBase/notes.php?view_id=1", 'GET', [], $cookieSec2);
    assert_test('V7 (Secure): Alice ditolak membaca catatan privat admin ?view_id=1 (HTTP 403)', $r['status'] === 403 && !str_contains($r['body'], 'FLAG{'));

    // 6. V6 Brute Force Rate Limiting
    $vulnBfBlocked = false;
    $bfVulnCk = tempnam(sys_get_temp_dir(), 'bfv_');
    for ($i = 0; $i < 6; $i++) {
        $r = http_req("$vulnBase/login.php", 'POST', ['username' => 'bob', 'password' => "salah_$i"], $bfVulnCk);
        if ($r['status'] === 429) {
            $vulnBfBlocked = true;
        }
    }
    @unlink($bfVulnCk);
    assert_test('V6 (Vulnerable): 6x login gagal tidak dibatasi', !$vulnBfBlocked);

    $bfCookie = tempnam(sys_get_temp_dir(), 'bfs_');
    $secBfPage = http_req("$secBase/login.php", 'GET', [], $bfCookie);
    $bfCsrf = extract_csrf($secBfPage['body']);
    $lastStatus = 0;
    for ($i = 0; $i < 6; $i++) {
        $r = http_req("$secBase/login.php", 'POST', ['csrf_token' => $bfCsrf, 'username' => 'bob', 'password' => "salah_$i"], $bfCookie);
        $lastStatus = $r['status'];
    }
    @unlink($bfCookie);
    assert_test('V6 (Secure): Percobaan ke-6 diblokir lockout sementara (HTTP 429)', $lastStatus === 429);

    // 7. F1 Register + F6 Valid Update + F2 Logout pada versi Secure
    $regCk = tempnam(sys_get_temp_dir(), 'regr_');
    $regPage = http_req("$secBase/register.php", 'GET', [], $regCk);
    $regCsrf = extract_csrf($regPage['body']);
    $rReg = http_req("$secBase/register.php", 'POST', [
        'csrf_token' => $regCsrf,
        'username' => 'charlie_lab',
        'full_name' => 'Charlie Lab',
        'email' => 'charlie@securelogin.local',
        'password' => 'Charlie#2026!',
    ], $regCk);
    assert_test('F1 (Secure): Register user baru dengan password kuat berhasil', $rReg['status'] === 200 && str_contains($rReg['body'], 'Registrasi berhasil'));

    $profPage = http_req("$secBase/profile.php", 'GET', [], $cookieSec2);
    $profCsrf = extract_csrf($profPage['body']);
    $rProf = http_req("$secBase/profile.php", 'POST', [
        'csrf_token' => $profCsrf,
        'full_name' => 'Alice Updated',
        'email' => 'alice.updated@securelogin.local',
    ], $cookieSec2);
    assert_test('F6 (Secure): Update profil dengan CSRF token valid berhasil', $rProf['status'] === 200 && str_contains($rProf['body'], 'berhasil diperbarui'));

    // 8. V3 Password Hash Check langsung di SQLite DB
    $vulnDb = new PDO('sqlite:' . $vulnDir . '/storage/vulnerable.sqlite');
    $vulnHash = (string)$vulnDb->query("SELECT password_hash FROM users WHERE username = 'alice'")->fetchColumn();
    $vulnDb = null;
    assert_test('V3 (Vulnerable): Password tersimpan sebagai MD5 unsalted', $vulnHash === md5('Password123!'));

    $secDb = new PDO('sqlite:' . $secDir . '/storage/secure.sqlite');
    $secHash = (string)$secDb->query("SELECT password_hash FROM users WHERE username = 'alice'")->fetchColumn();
    $secDb = null;
    assert_test('V3 (Secure): Password tersimpan sebagai Bcrypt + salt dan valid dengan password_verify()',
        str_starts_with($secHash, '$2y$') && password_verify('Password123!', $secHash)
    );
    @unlink($regCk);
} finally {
    stop_server($vulnProc);
    stop_server($secProc);
    @unlink($cookieVuln1);
    @unlink($cookieVuln2);
    @unlink($cookieSec1);
    @unlink($cookieSec2);

    // Reset DB uji agar siap dipakai bersih oleh user saat membuka di browser
    foreach ([$vulnDir . '/storage/vulnerable.sqlite', $secDir . '/storage/secure.sqlite'] as $dbFile) {
        if (file_exists($dbFile)) {
            @unlink($dbFile);
        }
    }
}

echo "\nRingkasan Verifikasi: $passed PASS, $failed FAIL\n";
exit($failed > 0 ? 1 : 0);
