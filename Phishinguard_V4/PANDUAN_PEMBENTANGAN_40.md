# Panduan Pembentangan Progress FYP 40%: PhishinGuard

Panduan ini untuk pembentangan **progress 40%** kepada penyelia (SV). Fokusnya ialah **teras sistem**:
data, model ML, pengekstrakan ciri dan imbasan URL asas. Fungsi lain disimpan untuk pembentangan
70% dan 100%.

> Panduan penuh (semua fungsi) ada dalam [PANDUAN_PEMBENTANGAN.md](PANDUAN_PEMBENTANGAN.md).
> Guna panduan itu untuk pembentangan akhir.

---

## 1. Apa yang Dibentangkan pada 40%

Prinsip pemilihan: **tunjuk bahagian yang paling sukar dan paling penting dahulu** (enjin pengesanan).
SV lebih yakin jika teras ML sudah berfungsi, walaupun antara muka dan fungsi admin belum lengkap.

### ✅ Bentangkan (dikira sebagai 40%)

| # | Modul | Fail | Kenapa sesuai untuk 40% |
|---|---|---|---|
| 1 | Kajian awal dan dataset | `phishing.csv` | Asas projek: 11,054 URL, 30 ciri |
| 2 | Latihan dan perbandingan model | `Phishing URL Detection.ipynb` | Bukti kerja ML: 6 model dibandingkan |
| 3 | Model terpilih disimpan | `pickle/model.pkl` | Gradient Boosting, ketepatan 97.4% |
| 4 | Pengekstrakan 30 ciri URL | `feature.py` | Bahagian paling teknikal, tunjuk 2–3 ciri sahaja |
| 5 | Imbasan URL dengan model ML | `scanner.py` (Lapisan 3) | Enjin pengesanan berfungsi |
| 6 | Antara muka asas | `landing`, `signup`, `login`, `index`, `outcome` | Pengguna boleh daftar, log masuk, imbas URL dan lihat keputusan |
| 7 | Database asas | `database.py` (jadual Users, Activity) | Akaun dan sejarah imbasan disimpan |

### ⏳ Simpan untuk pembentangan seterusnya

| Fasa | Modul | Fail / halaman |
|---|---|---|
| **70%** | Lapisan 1 Blacklist dan Lapisan 2 Keyword | `scanner.py`, `admin_blacklist.html`, `admin_keywords.html` |
| **70%** | Admin Panel (urus pengguna, role, reset kata laluan) | `admin_panel.html`, route `/admin/*` |
| **70%** | Dashboard, carta dan carian sejarah | `dashboard.html`, `search_results.html` |
| **70%** | Feedback dan Contact Us | `feedback.html`, `publishfeedback.html`, `contact.html` |
| **100%** | Export laporan CSV dan PDF | route `/admin/export_*` |
| **100%** | Notifikasi emel admin | `notifier.py` |
| **100%** | Tukar kata laluan, hash scrypt, `secret_key` | `change_password.html`, `database.py` |
| **100%** | Ujian automatik (114 ujian) dan dokumen pengujian | `tests/`, `Dokumen_Pengujian_PhishinGuard.pdf` |

> Pembahagian ini memberi anda bahan yang jelas untuk setiap pembentangan, dan menunjukkan
> kemajuan yang konsisten.

---

## 2. Struktur Slaid (8–10 slaid, 10 minit)

| Slaid | Tajuk | Isi |
|---|---|---|
| 1 | Tajuk | Nama projek, nama anda, nama SV, tarikh |
| 2 | Latar belakang masalah | Phishing semakin meningkat; pengguna sukar bezakan URL palsu dan asli |
| 3 | Objektif | (1) Kaji ciri URL phishing, (2) bangunkan model ML pengesanan, (3) bangunkan sistem web untuk imbas URL |
| 4 | Skop | Pengguna: orang awam dan admin. Input: URL. Output: Selamat / Phishing |
| 5 | Metodologi | Model pembangunan (cth. Agile / Waterfall / Prototaip, ikut proposal anda) dan fasa semasa |
| 6 | Seni bina sistem | Rajah aliran ringkas (lihat Bahagian 3) |
| 7 | Dataset dan model | Jadual 6 model, Gradient Boosting dipilih (97.4%) |
| 8 | Progress 40% | Senarai ✅ siap dan ⏳ belum siap (Bahagian 1) |
| 9 | Demo | Demo langsung (Bahagian 4) |
| 10 | Perancangan seterusnya | Jadual 70% dan 100%, cabaran yang dihadapi |

---

## 3. Rajah Aliran untuk Slaid (versi 40%)

Tunjuk aliran **ML sahaja**. Lapisan Blacklist dan Keyword boleh ditulis sebagai *"dalam pembangunan"*.

```
 Pengguna masukkan URL
          │
          ▼
 feature.py → ekstrak 30 ciri URL
   (struktur URL, kandungan halaman, rekod domain, reputasi)
          │
          ▼
 model.pkl (Gradient Boosting) → predict_proba()
          │
          ▼
 < 50% selamat → PHISHING   |   ≥ 50% selamat → SELAMAT
          │
          ▼
 Simpan dalam database → papar halaman keputusan

 [Dalam pembangunan: Lapisan Blacklist dan Keyword sebelum model ML]
```

---

## 4. Urutan Demo (4–5 minit)

**Persediaan sebelum masuk bilik SV:**
- Jalankan `python app.py` dan buka <http://127.0.0.1:5000>.
- Sediakan **akaun pengguna biasa** (bukan `admin`) supaya menu Admin Panel tidak kelihatan.
- Pastikan ada internet (imbasan ambil 10–20 saat).
- Buka `phishing.csv` dan notebook dalam tab berasingan.

**Langkah demo:**
1. **Dataset:** buka `phishing.csv`, tunjuk 30 lajur ciri dan lajur `class`.
2. **Notebook:** tunjuk bahagian `train_test_split` (80/20) dan jadual perbandingan 6 model.
3. **Sistem web:**
   - Halaman landing → **Sign Up** → **Login**.
   - Imbas `www.ppj.gov.my` → keputusan **SELAMAT**.
   - Imbas URL mencurigakan, cth. `http://192.168.1.1/login` → tunjuk keputusan.
4. **Kod:** buka [scanner.py](scanner.py), tunjuk 3 baris teras model:
   ```python
   obj = FeatureExtraction(url)
   x = np.array(obj.getFeaturesList()).reshape(1, 30)
   y_pro_non_phishing = gbc.predict_proba(x)[0, 1]
   ```
   Kemudian buka [feature.py](feature.py), tunjuk 1–2 ciri mudah (cth. `UsingIP`, `LongURL`).

**Perkara yang perlu dielak semasa demo 40%:**
- Jangan log masuk sebagai `admin` (Admin Panel, Export, Blacklist akan kelihatan).
- Jangan imbas URL phishing yang sama dua kali. URL yang dikesan ML sebagai phishing (≥ 90%) ditambah ke Blacklist
  secara automatik, jadi imbasan kedua akan menunjukkan *"Blacklist"*. Jika berlaku, terangkan:
  *"Ini lapisan Blacklist yang sedang saya bangunkan untuk fasa seterusnya."*
- Jangan buka menu Dashboard, Feedback atau Search jika mahu simpan untuk 70%.

---

## 5. Skrip Ringkas (boleh terus digunakan)

**Pembukaan:**
> *"Projek saya ialah PhishinGuard, sistem web untuk mengesan URL phishing menggunakan Machine
> Learning. Setakat ini saya telah menyiapkan kira-kira 40%, iaitu enjin pengesanan dan antara muka
> asas."*

**Dataset dan model:**
> *"Saya menggunakan dataset Kaggle yang mengandungi 11 ribu URL dengan 30 ciri. Saya membandingkan
> enam algoritma, dan Gradient Boosting memberi ketepatan tertinggi iaitu 97.4% pada data ujian.
> Model ini disimpan dan digunakan dalam sistem."*

**Pengekstrakan ciri:**
> *"Untuk URL baharu, sistem perlu mengira 30 ciri yang sama seperti dalam dataset. Contohnya, jika
> URL menggunakan alamat IP dan bukan nama domain, ciri UsingIP diberi nilai -1, iaitu phishing."*

**Penutup:**
> *"Untuk fasa seterusnya, saya akan menambah lapisan Blacklist dan Keyword supaya ancaman yang sudah
> diketahui dapat disekat lebih pantas, membangunkan Admin Panel, dashboard, laporan dan notifikasi
> emel, serta menjalankan pengujian sistem."*

---

## 6. Jadual Perancangan (untuk slaid terakhir)

Laraskan tarikh mengikut kalendar FYP anda.

| Fasa | Sasaran | Tugasan utama |
|---|---|---|
| 40% | *(tarikh pembentangan ini)* | Dataset, model ML, ekstrak ciri, imbas URL, login/daftar |
| 70% | *(tarikh)* | Blacklist, Keyword, Admin Panel, Dashboard, Feedback, Search |
| 100% | *(tarikh)* | Export CSV/PDF, notifikasi emel, keselamatan kata laluan, pengujian penuh, laporan akhir |

---

## 7. Soalan yang Mungkin Ditanya SV pada 40%

**S: Kenapa pilih Gradient Boosting?**
> Ketepatan tertinggi (97.4%) antara 6 model. Ia membina banyak pokok keputusan berturutan, setiap
> pokok membetulkan kesilapan pokok sebelumnya, dan sesuai untuk data bernilai -1, 0, 1.

**S: Dataset ini lama, adakah masih relevan?**
> Dataset dibina sekitar 2015, jadi ada phishing moden yang terlepas. Sebab itu saya merancang lapisan
> Blacklist dan Keyword pada fasa seterusnya untuk menyokong model ML.

**S: Bagaimana sistem dapatkan ciri seperti umur domain dan trafik laman?**
> Melalui WHOIS/RDAP untuk umur domain dan senarai Tranco untuk ranking trafik (pengganti Alexa).
> Jika servis gagal dihubungi, ciri diberi nilai neutral supaya sistem tidak tergantung.

**S: Kenapa imbasan mengambil masa 10–20 saat?**
> Sistem memuat turun halaman dan menyemak rekod domain secara langsung. Ini perlu untuk ciri
> kandungan dan domain.

**S: Apa cabaran setakat ini?**
> (Pilih yang benar bagi anda) Contoh: servis Alexa dan Google PageRank telah ditutup, jadi saya perlu
> cari pengganti; laman bank yang menyekat bot pada mulanya tersalah dikesan sebagai phishing.

**S: Apa langkah seterusnya?**
> Rujuk jadual Bahagian 6.

---

## 8. Senarai Semak Sebelum Pembentangan

- [ ] Slaid 8–10 muka siap
- [ ] `python app.py` berjalan tanpa ralat
- [ ] Akaun pengguna biasa untuk demo sudah didaftar
- [ ] Internet stabil (atau sediakan tangkapan skrin sebagai sandaran)
- [ ] Notebook dan `phishing.csv` dibuka dalam tab
- [ ] Tangkapan skrin keputusan SELAMAT dan PHISHING (sandaran jika demo gagal)
- [ ] Jadual perancangan 70% dan 100% dengan tarikh
