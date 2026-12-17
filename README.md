# SafeProof — Digital Evidence Organizer & Integrity Verifier

**SafeProof** adalah aplikasi web berbasis Python Flask yang dirancang untuk membantu pengguna—khususnya pelajar dan mahasiswa yang menghadapi perundungan siber (*online harassment*)—dalam mengumpulkan, mengelola, mencatat kronologi, dan memverifikasi keaslian bukti digital secara terstruktur sebelum pelaporan resmi.

Aplikasi ini menggunakan fungsi hash kriptografi **SHA-256** untuk memastikan integritas setiap file bukti serta mencatat setiap aktivitas ke dalam log **Chain of Custody**.

---

## Fitur Utama

* **Autentikasi & Isolasi Akses Pengguna**: Sistem registrasi, login, logout, pengelolaan profil, serta pembaruan kata sandi (`werkzeug.security`) di mana setiap user hanya dapat mengakses kasus miliknya sendiri.
* **Manajemen Kasus (*Case Management*)**: Pengelompokan bukti digital berdasarkan masing-masing kasus lengkap dengan judul dan deskripsi insiden.
* **Unggah Bukti & Pencatatan Metadata**: Mendukung berbagai format file bukti (`PNG`, `JPG`, `JPEG`, `WEBP`, `PDF`) disertai catatan platform, akun pelaku (simulasi), waktu kejadian, dan kronologi.
* **Hashing SHA-256 Otomatis**: Menghitung nilai sidik jari digital (`SHA-256`) dan ukuran file secara otomatis saat bukti diunggah ke server.
* **Verifikasi Integritas & Audit Folder Server**:
  * **Verify File Uji**: Memeriksa ulang kecocokan hash SHA-256 file fisik saat ini dengan hash awal di database (`VALID`, `TAMPERED`, atau `MISSING`).
  * **Audit Folder Server**: Memindai seluruh file bukti dalam satu kasus secara massal untuk mendeteksi perubahan atau kehilangan file.
* **Log Aktivitas (*Chain of Custody*)**: Merekam setiap tindakan penting (`CREATE_CASE`, `UPLOAD_EVIDENCE`, `VERIFY_SUCCESS`, `VERIFY_TAMPERED`, `AUDIT_FILES`, `GENERATE_REPORT`) secara kronologis.
* **Laporan Siap Cetak / PDF**: Halaman ringkasan kasus, daftar hash SHA-256, dan riwayat *Chain of Custody* yang siap dicetak atau disimpan sebagai PDF.

---

## Teknologi yang Digunakan

* **Backend**: Python 3, Flask
* **Database**: MySQL (`mysql-connector-python`)
* **Keamanan & Kriptografi**: `hashlib` (SHA-256), `werkzeug.security` (Password Hashing & `secure_filename`)
* **Frontend**: HTML5, Bootstrap 6 (Alpha)

---

## Struktur Proyek

```text
safeproof/
├── app/
│   ├── static/
│   │   └── css/
│   ├── templates/
│   │   ├── index.html          # Dashboard daftar kasus & buat kasus baru
│   │   ├── case_detail.html    # Detail kasus, unggah bukti, verifikasi & log
│   │   ├── report.html         # Tampilan laporan siap cetak / PDF
│   │   ├── login.html          # Halaman login pengguna
│   │   ├── register.html       # Halaman registrasi akun
│   │   └── profile.html        # Halaman profil & ubah password
│   ├── uploads/                # Direktori penyimpanan file bukti (diabaikan oleh Git)
│   └── app.py                  # Logika utama aplikasi Flask & rute endpoint
├── .gitignore
├── requirements.txt
├── wsgi.py
└── README.md
```

---

## Skema Database (`db_safeproof`)

Aplikasi menggunakan 4 tabel utama di MySQL dengan relasi `Foreign Key`:

1. **`users`**: Menyimpan kredensial pengguna (`id`, `username`, `email`, `password_hash`, `created_at`).
2. **`cases`**: Menyimpan daftar kasus per pengguna (`id`, `user_id`, `title`, `description`, `created_at`).
3. **`evidences`**: Menyimpan metadata dan hash bukti (`id`, `case_id`, `file_name`, `file_path`, `file_size`, `sha256_hash`, `platform`, `perpetrator_username`, `incident_date`, `incident_notes`, `uploaded_at`).
4. **`activity_logs`**: Menyimpan jejak audit *Chain of Custody* (`id`, `case_id`, `evidence_id`, `action`, `details`, `created_at`).
<img width="601" height="431" alt="Screenshot 2026-12-17 at 23 30 01" src="https://github.com/user-attachments/assets/ca67eb3f-c3fa-49a7-9a2e-6465263fae88" />


---

## Cara Menjalankan di Lokal

1. **Clone repositori ini**
   ```bash
   git clone https://github.com
   cd safeproof
   ```

2. **Buat dan aktifkan *virtual environment***
   ```bash
   python3 -m venv venv
   source venv/bin/activate      # macOS / Linux
   # venv\Scripts\activate       # Windows
   ```

3. **Instal seluruh dependensi**
   ```bash
   pip install -r requirements.txt
   ```

4. **Konfigurasi Database MySQL**
   * Buat database baru bernama `db_safeproof` beserta tabel `users`, `cases`, `evidences`, dan `activity_logs`.
   * Sesuaikan konfigurasi `DB_CONFIG` (`host`, `port`, `user`, `password`, `database`) di dalam file `app/app.py`.

5. **Jalankan server Flask**
   ```bash
   python3 app/app.py
   ```
   Buka browser dan akses **`http://127.0.0.1:5001`**.

---

## Batasan Prototipe (PoC)

* **Verifikasi *On-Demand***: Pengecekan integritas hash berjalan saat halaman dimuat ulang (*refresh*) atau ketika tombol **Verify File Uji** / **Audit Folder Server** ditekan, bukan pemantauan *real-time* di latar belakang.
* **Audit Satu Arah**: Sistem memverifikasi kecocokan catatan database terhadap folder penyimpanan server (`DB -> Server`). Perubahan atau penghapusan record bukti secara langsung melalui klien database eksternal (seperti DBeaver) belum mendeteksi *orphan file* di server secara otomatis.

---

## Catatan Etika & Privasi

* Prototipe ini dikembangkan untuk tujuan edukasi, riset, dan demonstrasi penanganan bukti digital.
* Gunakan **data simulasi/dummy** selama proses pengujian lokal dan hindari mengunggah data sensitif atau bukti nyata ke repositori publik (pastikan folder `app/uploads/` terdaftar di dalam `.gitignore`).
