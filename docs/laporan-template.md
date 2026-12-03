# Laporan Keamanan Aplikasi Web: SecureLogin Lab

**Penulis**: Alvino Aldorino  
**Tujuan**: Portofolio Pendaftaran Beasiswa Akademi Prestasi Cyber Security  
**Tanggal**: *(Isi tanggal penyusunan)*  

---

## 1. Ringkasan Eksekutif

SecureLogin Lab adalah studi komparatif keamanan aplikasi web yang terdiri dari dua lingkungan terisolasi: versi **Vulnerable** (memiliki 7 kerentanan OWASP Top 10 yang disengaja) dan versi **Secure** (seluruh kerentanan telah dimitigasi). Pengujian dilakukan sepenuhnya pada lingkungan `localhost` menggunakan Browser DevTools dan skrip verifikasi otomatis.

## 2. Ruang Lingkup & Lingkungan Uji

- **Stack**: PHP 8.5 Native + SQLite/MySQL (PDO) + HTML/CSS/JS
- **Lingkungan Uji**:
  - Versi Vulnerable: `http://127.0.0.1:8001`
  - Versi Secure: `http://127.0.0.1:8002`
- **Fitur yang Diuji**: Register (F1), Login/Logout (F2), Dashboard (F3), Catatan/Komentar (F4), Pencarian (F5), Edit Profil (F6).

## 3. Ringkasan Temuan & Hasil Uji (Before vs After)

| ID | Kerentanan | Severity | Status di Vulnerable | Status di Secure |
|---|---|---|---|---|
| V1 | SQL Injection (Login & Search) | Critical | Rentan (Auth bypass & UNION dump berhasil) | Aman (100% diblokir dengan Prepared Statement) |
| V2 | XSS (Stored & Reflected) | High | Rentan (Script tereksekusi di browser) | Aman (`htmlspecialchars` + CSP nonce memblokir) |
| V3 | Weak Password Storage (MD5) | High | Rentan (MD5 tanpa salt) | Aman (Bcrypt cost 12 + random salt) |
| V4 | Cross-Site Request Forgery (CSRF) | Medium | Rentan (Profil berubah tanpa token) | Aman (CSPRNG CSRF token → HTTP 403) |
| V5 | Insecure Session & Cookie | Medium | Rentan (`HttpOnly=false`, tanpa regenerasi ID) | Aman (`HttpOnly`, `SameSite=Strict`, regenerasi ID) |
| V6 | Missing Brute Force Protection | Medium | Rentan (Percobaan tanpa batas) | Aman (Lockout 5 menit setelah 5x gagal → HTTP 429) |
| V7 | Broken Access Control (IDOR) | High | Rentan (Akses catatan privat & profil user lain) | Aman (Cek kepemilikan di server → HTTP 403) |

## 4. Detail Teknis & Bukti Pengujian

*(Tempelkan screenshot Before vs After dari folder `docs/screenshots/` pada setiap poin di bawah ini sebelum di-export ke PDF.)*

### 4.1 V1 — SQL Injection
- **Akar Masalah**: Penggabungan string input langsung ke query SQL pada `login.php` dan `notes.php`.
- **Eksploitasi**: Payload `admin' -- ` berhasil melewati autentikasi; payload `UNION SELECT` mengekstrak seluruh hash password tabel `users`.
- **Perbaikan**: Menggunakan `PDO::prepare()` dengan `ATTR_EMULATE_PREPARES => false`.

### 4.2 V2 — Cross-Site Scripting (XSS)
- **Akar Masalah**: Output komentar dan kata kunci pencarian dicetak mentah tanpa encoding.
- **Eksploitasi**: `<script>` dan `<img onerror=...>` berhasil membaca `document.cookie`.
- **Perbaikan**: Fungsi escape `e()` (`htmlspecialchars` UTF-8) di seluruh output + header `Content-Security-Policy` berbasis nonce.

### 4.3 V3 — Penyimpanan Password Lemah
- **Akar Masalah**: Penggunaan `md5()` yang cepat dan tanpa salt.
- **Perbaikan**: Migrasi ke `password_hash(..., PASSWORD_BCRYPT, ['cost' => 12])` + aturan kompleksitas password.

### 4.4 V4 — CSRF
- **Akar Masalah**: Endpoint `POST` menerima perubahan data tanpa validasi token asal permintaan.
- **Perbaikan**: Token acak 256-bit per sesi (`random_bytes(32)`) diverifikasi menggunakan `hash_equals()`.

### 4.5 V5 — Session & Cookie Tidak Aman
- **Perbaikan**: Mengaktifkan `HttpOnly`, `SameSite=Strict`, `use_strict_mode=1`, `session_regenerate_id(true)` setelah login, dan `Clear-Site-Data` saat logout.

### 4.6 V6 — Tidak Ada Pembatasan Login (Brute Force)
- **Perbaikan**: Pencatatan percobaan gagal di tabel `login_attempts` dengan ambang 5 percobaan dalam 10 menit dan penguncian 5 menit (HTTP 429).

### 4.7 V7 — Broken Access Control (IDOR)
- **Perbaikan**: Validasi kepemilikan `user_id === $_SESSION['user_id']` di sisi server pada endpoint profil maupun catatan.

## 5. Refleksi & Pembelajaran

- Memahami kerentanan dari sudut pandang penyerang membantu merancang pertahanan berlapis (*defense in depth*).
- Validasi sisi klien (HTML/JS) hanya untuk kenyamanan pengguna; kontrol keamanan sejati (prepared statements, authorization, CSRF, rate limit) **wajib** ditegakkan di sisi server.
