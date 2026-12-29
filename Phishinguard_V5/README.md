# PhishinGuard — Sistem Penapisan dan Pengesanan URL Phishing

PhishinGuard ialah aplikasi web (Flask) yang menyemak sama ada sesuatu URL selamat atau phishing.
Setiap URL disemak melalui tiga lapisan:

1. **Blacklist**: senarai URL phishing yang diurus oleh admin.
2. **Keyword**: kata kunci mencurigakan dalam URL.
3. **Model Machine Learning**: Gradient Boosting Classifier yang dilatih dengan dataset Kaggle
   *Phishing Website Detector* (`phishing.csv`, 11,054 rekod, 30 ciri URL).

---

## 1. Keperluan

| Perkara | Versi |
|---|---|
| Python | 3.12 (disyorkan) |
| Sistem operasi | Windows 10/11 (diuji), macOS, Linux |
| Sambungan internet | Diperlukan semasa imbasan URL (muat turun halaman, Tranco, RDAP/WHOIS) |

Semak versi Python:

```bash
python --version
```

Jika Python belum dipasang, muat turun dari <https://www.python.org/downloads/>.
Semasa memasang di Windows, tandakan **"Add Python to PATH"**.

---

## 2. Pemasangan

### Langkah 1: Buka folder projek

```bash
cd "Phishinguard_V4 - 24_11_2026"
```

### Langkah 2: Cipta virtual environment

```bash
python -m venv .venv
```

> Jika folder `.venv` sudah wujud (disalin dari komputer lain), padam dahulu dan cipta semula.
> Virtual environment tidak boleh dipindahkan antara komputer.

### Langkah 3: Aktifkan virtual environment

**Windows (Command Prompt):**
```bat
.venv\Scripts\activate
```

**Windows (PowerShell):**
```powershell
.venv\Scripts\Activate.ps1
```
> Jika keluar ralat *"running scripts is disabled"*, jalankan dahulu:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

**macOS / Linux:**
```bash
source .venv/bin/activate
```

Selepas aktif, `(.venv)` akan muncul di hadapan prompt terminal.

### Langkah 4: Pasang library

```bash
pip install -r requirements.txt
```

### Langkah 5 (Pilihan): Tetapkan notifikasi emel admin

Sistem boleh menghantar emel kepada admin apabila:
- pengguna baharu berjaya mendaftar, dan
- model ML mengesan URL yang **100% phishing**.

Untuk mengaktifkannya, salin fail contoh dan isi nilainya:

**Windows:**
```bat
copy .email_config.example .email_config
```

**macOS / Linux:**
```bash
cp .email_config.example .email_config
```

| Tetapan | Penerangan |
|---|---|
| `PHISHINGUARD_SMTP_USER` | Akaun Gmail penghantar |
| `PHISHINGUARD_SMTP_PASSWORD` | **Gmail App Password** 16 aksara, bukan kata laluan Gmail biasa. 2-Step Verification mesti aktif. Dapatkan di <https://myaccount.google.com/apppasswords>. |
| `PHISHINGUARD_ADMIN_EMAIL` | Peti emel admin yang menerima notifikasi |
| `PHISHINGUARD_SMTP_HOST`, `PHISHINGUARD_SMTP_PORT` | Pilihan. Lalai `smtp.gmail.com` dan `587`. |

Tetapan ini juga boleh diberi melalui pemboleh ubah persekitaran dengan nama yang sama
(diutamakan berbanding fail). Fail `.email_config` tidak dimasukkan ke git (`.gitignore`).

> Jika langkah ini dilangkau, sistem tetap berfungsi seperti biasa. Notifikasi hanya tidak dihantar.

### Langkah 6: Jalankan aplikasi

```bash
python app.py
```

Buka pelayar web dan pergi ke: **<http://127.0.0.1:5000>**

Untuk menghentikan server, tekan `Ctrl + C` dalam terminal.

---

## 3. Akaun Admin

Admin boleh mengakses **Admin Panel** (urus pengguna dan role, reset kata laluan, feedback,
log aktiviti, blacklist, kata kunci (keywords), maklumat Contact Us, dan export CSV/PDF).

- **Menggunakan `database.db` sedia ada:** log masuk dengan akaun admin yang sudah wujud.
- **Menggunakan database baharu (kosong):** daftar akaun melalui halaman **Sign Up** dengan
  username **`admin`**. Akaun dengan username `admin` sentiasa mendapat akses admin.
  Selepas itu, admin boleh melantik pengguna lain sebagai admin melalui
  *Admin Panel → Users → Role*.

### Reset dan tukar kata laluan

1. Pengguna yang lupa kata laluan menghubungi admin. Admin tetapkan **kata laluan sementara**
   melalui *Admin Panel → Users → Reset Password*.
2. Pengguna log masuk dengan kata laluan sementara itu dan terus dibawa ke halaman
   **Change Password**. Halaman lain tidak boleh dibuka selagi kata laluan belum ditukar.
3. Pengguna masukkan kata laluan sementara, kata laluan baharu (sekurang-kurangnya 6 aksara)
   dan pengesahan. Selepas berjaya, pengguna dibawa ke halaman Profile.
4. Pengguna juga boleh menukar kata laluan bila-bila masa melalui butang
   **Change Password** di halaman *User Profile*.

**Keselamatan:** kata laluan disimpan sebagai hash (scrypt + salt), bukan teks biasa.
Kunci sesi Flask dijana secara rawak dalam fail `.secret_key` pada kali pertama aplikasi
dijalankan. Untuk pelayan sebenar, tetapkan pemboleh ubah persekitaran `PHISHINGUARD_SECRET_KEY`.
Jika fail `.secret_key` dipadam, semua pengguna perlu log masuk semula.

---

## 4. Struktur Projek

```
├── app.py                        # Aplikasi Flask: semua route/halaman
├── database.py                   # Fungsi database SQLite
├── scanner.py                    # Logik imbasan: Blacklist → Keyword → Model ML
├── feature.py                    # Pengekstrakan 30 ciri URL untuk model
├── notifier.py                   # Notifikasi emel kepada admin (Gmail SMTP)
├── pickle/model.pkl              # Model Gradient Boosting yang telah dilatih
├── phishing.csv                  # Dataset Kaggle (11,054 rekod, 30 ciri)
├── Phishing URL Detection.ipynb  # Notebook latihan dan perbandingan model
├── database.db                   # Database SQLite (dicipta automatik jika tiada)
├── .secret_key                   # Kunci sesi Flask (dijana automatik, jangan kongsi)
├── .email_config.example         # Contoh tetapan emel (salin ke .email_config)
├── .email_config                 # Tetapan emel sebenar (jangan kongsi, tidak masuk git)
├── requirements.txt              # Senarai library
├── tests/test_phishinguard.py    # 114 ujian automatik
├── PANDUAN_PEMBENTANGAN.md       # Penerangan kod untuk pembentangan
├── templates/                    # Halaman HTML (Jinja2)
└── static/                       # CSS, JavaScript, gambar
```

---

## 5. Menjalankan Ujian Automatik

```bash
python -m unittest discover -s tests -v
```

Ada 114 ujian yang meliputi model, 30 ciri URL, imbasan, database, log masuk, tukar kata laluan,
kawalan akses admin, export dan notifikasi emel. Ujian guna database sementara (`database.db` tidak diubah) dan tidak
perlukan internet. Pelayan SMTP disimulasikan, jadi tiada emel sebenar dihantar.
Keputusan dijangka: `OK (skipped=2)`.

Untuk turut menjalankan 2 ujian dalam talian (imbas laman sebenar):

```powershell
$env:PHISHINGUARD_ONLINE = "1"; python -m unittest discover -s tests -v
```

Penerangan setiap fungsi kod untuk pembentangan ada dalam [PANDUAN_PEMBENTANGAN.md](PANDUAN_PEMBENTANGAN.md).

---

## 6. Menjalankan Notebook Latihan (Pilihan)

Untuk melihat atau melatih semula model:

```bash
pip install jupyter matplotlib seaborn
jupyter notebook "Phishing URL Detection.ipynb"
```

> **Perhatian:** Model dalam `pickle/model.pkl` dimuatkan dengan **scikit-learn 1.8.0**
> (versi dalam `requirements.txt`). Jangan naik taraf scikit-learn tanpa melatih semula model.

---

## 7. Masalah Biasa

| Masalah | Penyelesaian |
|---|---|
| `ModuleNotFoundError: No module named 'flask'` (atau library lain) | Virtual environment belum aktif. Ulang **Langkah 3**, kemudian **Langkah 4**. |
| `'python' is not recognized...` | Python tiada dalam PATH. Pasang semula Python dan tandakan *"Add Python to PATH"*, atau guna `py` sebagai ganti `python`. |
| Port 5000 sedang digunakan | Tutup aplikasi lain yang guna port 5000, atau tukar baris terakhir `app.py` kepada `app.run(debug=True, port=5001)`. |
| Mesej *"Detection engine error"* semasa imbasan | Model gagal dimuatkan. Pastikan fail `pickle/model.pkl` wujud dan versi scikit-learn ialah 1.8.0. |
| Imbasan URL lambat (10–20 saat) | Normal. Sistem memuat turun halaman serta menyemak WHOIS/RDAP dan ranking Tranco. Pastikan ada sambungan internet. |
| Emel notifikasi tidak diterima | Semak `.email_config` sudah diisi lengkap. Lihat terminal: ralat dicetak sebagai `[Notifikasi] Gagal hantar emel ...`. Ralat `Username and Password not accepted` bermaksud App Password salah. Ralat `timed out` bermaksud rangkaian menyekat port 587, jadi cuba rangkaian lain. Semak juga folder Spam. |
| Selepas log masuk, semua halaman dibawa ke *Change Password* | Admin telah reset kata laluan akaun ini. Tukar kata laluan sementara kepada kata laluan baharu dahulu. |
| Amaran `InconsistentVersionWarning` dari scikit-learn | Boleh diabaikan. Model dilatih dengan versi lama dan `scanner.py` sudah mengendalikan perbezaan ini. |

---

## 8. Servis Luaran yang Digunakan

Sistem menggunakan servis percuma berikut (tiada API key diperlukan):

| Servis | Kegunaan |
|---|---|
| [Tranco](https://tranco-list.eu) | Ranking trafik laman web (pengganti Alexa yang telah ditutup) |
| [RDAP](https://rdap.org) | Tarikh pendaftaran domain (sandaran jika WHOIS disekat) |
| WHOIS | Tarikh pendaftaran dan tamat tempoh domain |
| Gmail SMTP | Hantar notifikasi emel kepada admin (perlu App Password, lihat **Langkah 5**) |

Jika servis ini tidak dapat dihubungi, sistem masih berfungsi. Ciri berkaitan akan
diberi nilai neutral atau dianggap berisiko. Jika laman yang diimbas itu sendiri tidak dapat
dihubungi (cth. timeout), keputusan ialah **Unverified**, bukan phishing, dan URL itu tidak
dimasukkan ke Blacklist. Blacklist automatik hanya untuk URL yang dikesan ML ≥ 90% phishing.

---

## v2 Production (Supabase + Resend + Railway)

| Komponen | Fail |
|---|---|
| Skema PostgreSQL + RLS | `migrations/001_init.sql` |
| Lapisan data (SQLite lokal / PostgreSQL production) | `database.py` |
| Emel notifikasi (Resend HTTPS API) | `notifier.py` |
| Imej kontena & Railway | `Dockerfile`, `.dockerignore`, `railway.toml` |
| Senarai pembolehubah persekitaran | `.env.example` |
| CI & keep-alive | `../.github/workflows/ci.yml`, `../.github/workflows/keepalive.yml` |

Jalankan ujian lokal:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
```

Tanpa `DATABASE_URL`, aplikasi menggunakan SQLite (`database.db`) seperti sebelum ini.
Dalam production, semua rahsia dimasukkan di Railway -> Variables (rujuk `.env.example`).
