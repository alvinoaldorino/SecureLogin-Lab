# Skenario Uji Kerentanan (Test Cases V1–V7)

Gunakan dokumen ini untuk mengulang pengujian secara manual (Browser / Burp Suite / DevTools) maupun merekam demo video *before vs after* untuk portofolio.

- **Target Vulnerable**: `http://127.0.0.1:8001`
- **Target Secure**: `http://127.0.0.1:8002`
- **Akun uji utama**: `alice` / `Password123!` (ID: `2`), target IDOR: `admin` (ID: `1`) dan `bob` (ID: `3`).

---

## V1 — SQL Injection (Form Login & Pencarian)

### V1-A: Auth Bypass pada Form Login
- **Langkah**:
  1. Buka `login.php`.
  2. Pada kolom **Username**, masukkan payload:
     ```text
     admin' -- 
     ```
     *(Catatan: sertakan 1 spasi setelah `--` agar valid di SQLite dan MySQL).*
  3. Pada kolom **Password**, masukkan teks acak misalnya `asal123`.
  4. Klik **Masuk**.
- **Hasil yang Diharapkan**:
  - **Vulnerable**: Login **berhasil** masuk sebagai `admin` tanpa mengetahui password asli.
  - **Secure**: Login **gagal** dengan pesan `"Username atau password salah"`.

### V1-B: UNION-Based Data Extraction pada Pencarian
- **Langkah**:
  1. Login sebagai `alice`.
  2. Buka `notes.php`.
  3. Masukkan payload di kolom pencarian (`?q=`):
     ```sql
     ' UNION SELECT id, 1, username, password_hash, 0, created_at, role FROM users -- 
     ```
  4. Klik **Cari**.
- **Hasil yang Diharapkan**:
  - **Vulnerable**: Daftar hasil menampilkan seluruh `username` dan `password_hash` (MD5) dari tabel `users`.
  - **Secure**: Payload dianggap literal string pencarian biasa dan menghasilkan `0` catatan (atau hanya catatan yang benar-benar berisi teks tersebut), tidak ada data tabel `users` yang bocor.

---

## V2 — Cross-Site Scripting (Stored & Reflected XSS)

### V2-A: Reflected XSS pada Pencarian
- **Langkah**:
  1. Login sebagai `alice` dan buka `notes.php`.
  2. Cari kata kunci:
     ```html
     <script>alert('Reflected-XSS')</script>
     ```
- **Hasil yang Diharapkan**:
  - **Vulnerable**: Pop-up `alert('Reflected-XSS')` muncul di browser karena `$q` dicetak mentah.
  - **Secure**: Teks `<script>alert('Reflected-XSS')</script>` ditampilkan aman sebagai teks biasa (ter-encode `&lt;script&gt;...`) dan diblokir oleh header `Content-Security-Policy`.

### V2-B: Stored XSS pada Catatan/Komentar
- **Langkah**:
  1. Login sebagai `alice` dan buka `notes.php`.
  2. Tambah catatan baru dengan isi:
     ```html
     <img src="x" onerror="alert('Cookie: ' + document.cookie)">
     ```
- **Hasil yang Diharapkan**:
  - **Vulnerable**: Setiap kali halaman `notes.php` dibuka, script `onerror` tereksekusi dan menampilkan isi cookie `VULN_SESSID=...` (karena cookie tidak memiliki flag `HttpOnly`).
  - **Secure**: Payload dirender sebagai teks literal tanpa eksekusi script.

---

## V3 — Penyimpanan Password Lemah

- **Langkah**:
  1. Daftarkan akun baru lewat `register.php` dengan password `Password123!` (sama dengan akun `alice`), atau lihat tampilan `Dashboard` di versi vulnerable.
  2. Bandingkan hash password di database `vulnerable` vs `secure`.
- **Hasil yang Diharapkan**:
  - **Vulnerable**: Hash tersimpan dalam format MD5 (`e10adc3949ba59abbe56e057f20f883e` / `482c811da5d5b4bc6d497ffa98491e38`) tanpa salt. Dua user dengan password sama menghasilkan hash identik dan mudah dipecahkan dengan rainbow table.
  - **Secure**: Hash diawali `$2y$12$...` (Bcrypt + salt acak per pengguna). Dua user dengan password sama menghasilkan hash yang berbeda.

---

## V4 — Cross-Site Request Forgery (CSRF)

- **Langkah**:
  1. Login sebagai `alice` pada kedua versi di browser (atau uji via `curl`).
  2. Buka `docs/csrf-poc.html` di browser, pilih target:
     - Tombol 1: kirim `POST` tanpa `csrf_token` ke `http://127.0.0.1:8001/profile.php?id=2` (Vulnerable).
     - Tombol 2: kirim `POST` tanpa `csrf_token` ke `http://127.0.0.1:8002/profile.php` (Secure).
  3. Atau uji langsung dengan `curl` menggunakan cookie sesi aktif tanpa `csrf_token`.
- **Hasil yang Diharapkan**:
  - **Vulnerable**: Profil `alice` langsung berubah menjadi `"Hacked via CSRF"` / `attacker@evil.local`.
  - **Secure**: Permintaan ditolak dengan **HTTP 403 Forbidden** (`Token CSRF tidak valid atau hilang`) dan diblokir juga oleh `SameSite=Strict`.

---

## V5 — Session & Cookie Tidak Aman

- **Langkah**:
  1. Buka `DevTools -> Application -> Cookies` (atau lihat header `Set-Cookie` di Network tab / Burp Suite) sebelum dan sesudah login.
  2. Catat nilai cookie session sebelum login lalu bandingkan dengan setelah login.
  3. Di Console DevTools, jalankan `document.cookie`.
- **Hasil yang Diharapkan**:
  - **Vulnerable**:
    - `HttpOnly` = tidak aktif (`document.cookie` menampilkan `VULN_SESSID=...`).
    - `SameSite` = kosong.
    - Session ID sebelum dan sesudah login bisa tetap sama (tidak di-regenerate).
  - **Secure**:
    - `HttpOnly` = aktif (`document.cookie` tidak dapat membaca `SECURE_SESSID`).
    - `SameSite` = `Strict`.
    - Session ID selalu berubah (di-regenerate) setelah login berhasil.

---

## V6 — Tidak Ada Pembatasan Login (Brute Force)

- **Langkah**:
  1. Kirim `POST` ke `login.php` untuk username `bob` dengan password salah sebanyak **6 kali berturut-turut**.
- **Hasil yang Diharapkan**:
  - **Vulnerable**: Semua 6 percobaan (dan seterusnya) diproses normal dengan status HTTP `200` tanpa jeda atau penguncian.
  - **Secure**: Setelah **5 kali gagal**, percobaan ke-6 dan berikutnya ditolak dengan **HTTP 429 Too Many Requests** serta pesan lockout sementara selama 5 menit (meskipun mencoba password benar saat masa lockout).

---

## V7 — Broken Access Control (IDOR)

### V7-A: Mengakses & Mengubah Profil User Lain
- **Langkah**:
  1. Login sebagai `alice` (User ID `2`).
  2. Akses `profile.php?id=1` (milik `admin`).
  3. Coba kirim perubahan profil untuk `id=1`.
- **Hasil yang Diharapkan**:
  - **Vulnerable**: Data `admin` tampil dan dapat diubah oleh `alice`.
  - **Secure**: Server membalas **HTTP 403 Forbidden** (`Akses ditolak: Anda tidak berhak melihat atau mengubah profil pengguna lain`).

### V7-B: Membaca Catatan Privat Admin & Menghapus Catatan User Lain
- **Langkah**:
  1. Login sebagai `alice` (User ID `2`).
  2. Buka `notes.php?view_id=1` (catatan privat milik `admin`).
  3. Coba hapus catatan milik `bob` (ID `3`).
- **Hasil yang Diharapkan**:
  - **Vulnerable**: Isi catatan privat admin (`FLAG{idor_private_note_exposed_2026}`) langsung terbaca, dan catatan milik user lain bisa dihapus via `?delete_id=3`.
  - **Secure**: Server menolak akses membaca catatan privat orang lain dan menolak penghapusan dengan **HTTP 403 Forbidden**.
