# SecureLogin Lab — Aplikasi Web Aman + Demo Kerentanan

**SecureLogin Lab** adalah project edukasi & portofolio cyber security yang membangun aplikasi web (Register, Login, Dashboard, Catatan/Komentar, Pencarian, dan Profil) dalam **dua versi terpisah**:

- **`vulnerable/`** — sengaja dibuat rentan terhadap 7 kerentanan web umum (OWASP Top 10) untuk demonstrasi lokal.
- **`secure/`** — aplikasi dengan fitur identik, tetapi seluruh kerentanan telah diperbaiki dengan praktik *secure coding* yang benar.

> **PERINGATAN ETIKA & KEAMANAN**
> Versi `vulnerable/` **TIDAK BOLEH** di-deploy ke internet publik. Gunakan hanya di `localhost` atau jaringan terisolasi untuk pembelajaran dan demonstrasi portofolio.

---

## Struktur Repository

```text
securelogin-lab/
├── README.md
├── test-cases.md              # Skenario uji V1–V7 (Before vs After)
├── docker-compose.yml         # Opsi jalankan dengan Docker
├── start-local.ps1            # Jalankan port 8001 & 8002 sekaligus (Windows)
├── verify_lab.php             # Script verifikasi otomatis F1–F6 & V1–V7
├── database/
│   └── schema_mysql.sql       # Skema MySQL (untuk Laragon / Docker)
├── docs/
│   ├── csrf-poc.html          # PoC demo CSRF (V4)
│   ├── laporan-template.md    # Kerangka laporan portofolio (siap export PDF)
│   └── screenshots/           # Tempat menyimpan bukti screenshot
├── vulnerable/                # Versi rentan (Port 8001)
└── secure/                    # Versi aman (Port 8002)
```

---

## Fitur Aplikasi (Ada di Kedua Versi)

| ID | Fitur | File |
|---|---|---|
| F1 | Register | `register.php` |
| F2 | Login / Logout | `login.php`, `logout.php` |
| F3 | Dashboard | `dashboard.php` |
| F4 | Catatan / Komentar | `notes.php` |
| F5 | Pencarian Catatan | `notes.php?q=...` |
| F6 | Edit Profil | `profile.php` |

## Daftar Kerentanan & Perbaikan (V1–V7)

| ID | Kerentanan | Versi Vulnerable | Versi Secure |
|---|---|---|---|
| V1 | **SQL Injection** | Concatenation string pada `login.php` dan `notes.php?q=` | `PDO::prepare()` + parameterized query |
| V2 | **XSS (Stored & Reflected)** | Output dicetak mentah tanpa escaping & tanpa CSP | `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')` + strict CSP nonce |
| V3 | **Penyimpanan Password Lemah** | `md5($password)` tanpa salt | `password_hash(..., PASSWORD_BCRYPT, ['cost' => 12])` + `password_verify()` |
| V4 | **CSRF** | Form `POST` tanpa anti-CSRF token | CSPRNG token 256-bit divalidasi dengan `hash_equals()` |
| V5 | **Session/Cookie Tidak Aman** | `HttpOnly=false`, `SameSite` kosong, tanpa `session_regenerate_id()` | `HttpOnly=true`, `SameSite=Strict`, `use_strict_mode=1`, `session_regenerate_id(true)` |
| V6 | **Tanpa Batas Brute Force** | Percobaan login gagal tidak dibatasi | Rate limit: 5 kali gagal / 10 menit → lockout 5 menit (HTTP 429) |
| V7 | **Broken Access Control (IDOR)** | Akses/ubah `profile.php?id=` & `notes.php?view_id=/delete_id=` milik user lain | Verifikasi `user_id === $_SESSION['user_id']` di server (HTTP 403) |

---

## Cara Menjalankan

### Opsi 1: Langsung di Lokal dengan PHP (Zero-Config SQLite)

Default project menggunakan **SQLite** yang otomatis membuat database terpisah (`vulnerable/storage/vulnerable.sqlite` dan `secure/storage/secure.sqlite`) serta akun demo saat pertama dibuka.

Jalankan lewat PowerShell dari folder `securelogin-lab/`:

```powershell
.\start-local.ps1
```

Atau jalankan di dua terminal terpisah:

```powershell
php -S 127.0.0.1:8001 -t vulnerable
php -S 127.0.0.1:8002 -t secure
```

Lalu buka di browser:
- **Versi Vulnerable**: `http://127.0.0.1:8001`
- **Versi Secure**: `http://127.0.0.1:8002`

### Opsi 2: Menggunakan Laragon (Windows + MySQL)

Project ini siap dijalankan di **Laragon**:

1. Salin (atau buat junction/symlink) folder `securelogin-lab` ke `C:\laragon\www\securelogin-lab`.
2. **Jika ingin memakai MySQL Laragon**:
   - Buka **HeidiSQL / phpMyAdmin / Terminal MySQL** di Laragon, jalankan isi file `database/schema_mysql.sql` untuk membuat 2 database terpisah (`securelogin_vuln` dan `securelogin_secure`).
   - Edit `vulnerable/config.php` dan `secure/config.php`, ubah `DB_DRIVER` default menjadi `'mysql'`.
   - Saat dibuka pertama kali, tabel & akun demo otomatis dibuat jika masih kosong.
3. **Jika tetap memakai SQLite di Laragon**: tidak perlu ubah `config.php`, langsung bisa jalan di Apache/Nginx Laragon (pastikan ekstensi `pdo_sqlite` aktif di PHP Laragon).
4. Akses lewat Virtual Host Laragon atau `http://localhost/securelogin-lab/vulnerable/` dan `http://localhost/securelogin-lab/secure/`.
   - *Tips untuk Virtual Host*: arahkan document root `vulnerable.test` ke `...\vulnerable` dan `secure.test` ke `...\secure`.

### Opsi 3: Docker Compose

```bash
docker compose up -d
```

---

## Akun Demo Bawaan

| Username | Password | Role |
|---|---|---|
| `admin` | `AdminLab#2026` | `admin` |
| `alice` | `Password123!` | `user` |
| `bob` | `BobSecret456!` | `user` |

---

## Verifikasi Otomatis

Untuk menguji seluruh fitur (F1–F6) dan memastikan V1–V7 **berhasil dieksploitasi di versi vulnerable** dan **100% diblokir di versi secure**:

```powershell
php verify_lab.php
```
