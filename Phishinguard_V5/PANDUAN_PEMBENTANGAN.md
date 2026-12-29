# Panduan Pembentangan Kod: PhishinGuard

Panduan ini menerangkan setiap bahagian kod mengikut urutan yang mudah dibentangkan:
**data → model → ciri URL → imbasan → aplikasi web → database → notifikasi emel → ujian**.

Setiap bahagian ada:
- **Apa yang dibuat:** penerangan fungsi
- **Cara cerita:** ayat ringkas yang boleh terus digunakan semasa membentang
- **Lokasi kod:** fail dan nombor baris untuk ditunjukkan di skrin

---

## 0. Gambaran Keseluruhan (buka dengan ini)

> *"PhishinGuard ialah sistem web untuk mengesan URL phishing. Pengguna masukkan URL, dan sistem
> menyemaknya melalui tiga lapisan: Blacklist, Keyword, dan model Machine Learning yang dilatih
> dengan dataset Kaggle yang mengandungi 30 ciri URL."*

### Aliran imbasan URL

```
 Pengguna masukkan URL (halaman Home)
            │
            ▼
 app.py → error()                       ← terima borang imbasan
            │
            ▼
 scanner.py → scan_url_detailed()
            │
   ┌────────┴──────────────────────────────────────────────┐
   │ Lapisan 1: BLACKLIST  → ada dalam senarai? → DISEKAT     │
   │ Lapisan 2: KEYWORD    → ada kata kunci?    → DISEKAT     │
   │ Lapisan 3: MODEL ML                                    │
   │    feature.py → FeatureExtraction → 30 nilai ciri      │
   │    laman tidak dapat dihubungi?   → UNVERIFIED         │
   │    model.pkl  → predict_proba()   → % selamat          │
   │    < 50% selamat → PHISHING,  ≥ 50% → SELAMAT          │
   └────────┬──────────────────────────────────────────────┘
            ▼
 Jika ML kesan ≥ 90% phishing → URL ditambah ke Blacklist secara automatik
 Aktiviti direkod dalam database
            │
            ├── Jika model ML kesan 100% phishing → notifier.py emel admin
            ▼
 Halaman keputusan (outcome.html)
```

### Fail utama

| Fail | Peranan |
|---|---|
| `phishing.csv` | Dataset Kaggle: 11,054 URL, 30 ciri, label phishing/legit |
| `Phishing URL Detection.ipynb` | Melatih dan membandingkan 6 model ML |
| `pickle/model.pkl` | Model terbaik (Gradient Boosting) yang telah disimpan |
| `feature.py` | Mengira 30 ciri untuk URL baharu |
| `scanner.py` | Logik imbasan 3 lapisan |
| `app.py` | Aplikasi web Flask: semua halaman dan fungsi |
| `database.py` | Semua operasi database SQLite |
| `notifier.py` | Notifikasi emel kepada admin melalui Gmail SMTP |
| `.email_config.example` | Contoh tetapan emel (disalin ke `.email_config`, tidak dimasukkan ke git) |
| `templates/` | Halaman HTML |
| `tests/test_phishinguard.py` | 114 ujian automatik |

---

## 1. Dataset (`phishing.csv`)

**Apa yang dibuat:**
- Dataset Kaggle *Phishing Website Detector*, berasal daripada dataset UCI oleh Mohammad, Thabtah & McCluskey.
- Ada 11,054 rekod: 6,157 legit (`class = 1`) dan 4,897 phishing (`class = -1`).
- Setiap rekod ada 30 ciri. Setiap ciri bernilai **1 = legit, 0 = mencurigakan, -1 = phishing**.

**Cara cerita:**
> *"Saya menggunakan dataset Kaggle yang mengandungi 11 ribu URL. Setiap URL telah ditukar kepada
> 30 ciri bernombor: 1 untuk ciri legit, 0 untuk mencurigakan, dan -1 untuk phishing. Contohnya,
> jika URL menggunakan alamat IP dan bukan nama domain, ciri UsingIP bernilai -1."*

### 30 ciri, dibahagi kepada 4 kumpulan

| Kumpulan | Ciri | Apa yang disemak |
|---|---|---|
| **A. Struktur URL** (dari teks URL sahaja) | 1. UsingIP | URL guna alamat IP, bukan nama domain |
| | 2. LongURL | Panjang URL (< 54 aksara = legit, > 75 = phishing) |
| | 3. ShortURL | Guna pemendek URL (bit.ly, tinyurl) |
| | 4. Symbol@ | Ada simbol `@` (pelayar abaikan semua sebelum `@`) |
| | 5. Redirecting// | Ada `//` di tengah URL (redirect tersembunyi) |
| | 6. PrefixSuffix- | Ada `-` dalam domain (cth. `paypal-secure.com`) |
| | 7. SubDomains | Terlalu banyak subdomain |
| | 11. NonStdPort | Guna port bukan standard (cth. `:8080`) |
| | 12. HTTPSDomainURL | Perkataan "https" dalam nama domain untuk menipu |
| **B. Kandungan halaman** (HTML dimuat turun) | 8. HTTPS | Guna HTTPS dengan sijil SSL yang sah |
| | 10. Favicon | Ikon laman dimuat dari domain lain |
| | 13. RequestURL | % gambar/video dari domain luar |
| | 14. AnchorURL | % pautan `<a>` yang kosong, `#`, atau ke domain luar |
| | 15. LinksInScriptTags | % fail script/CSS dari domain luar |
| | 16. ServerFormHandler | Borang hantar data ke tempat kosong atau domain luar |
| | 17. InfoEmail | Borang hantar maklumat melalui email (`mailto:`) |
| | 19. WebsiteForwarding | Bilangan redirect |
| | 20. StatusBarCust | Ubah status bar untuk sembunyikan pautan sebenar |
| | 21. DisableRightClick | Matikan klik kanan (elak pengguna lihat kod) |
| | 22. UsingPopupWindow | Pop-up meminta input pengguna |
| | 23. IframeRedirection | Iframe tersembunyi |
| **C. Rekod domain** (WHOIS/RDAP/DNS) | 9. DomainRegLen | Domain didaftar lebih 1 tahun |
| | 18. AbnormalURL | Identiti WHOIS tidak sepadan dengan URL |
| | 24. AgeofDomain | Umur domain sekurang-kurangnya 6 bulan |
| | 25. DNSRecording | Domain ada rekod DNS |
| **D. Reputasi** (Tranco, senarai laporan) | 26. WebsiteTraffic | Ranking trafik laman |
| | 27. PageRank | Populariti laman |
| | 28. GoogleIndex | Laman diindeks / dikenali |
| | 29. LinksPointingToPage | Bilangan pautan dari laman lain |
| | 30. StatsReport | Domain/IP dalam senarai laporan phishing |

---

## 2. Latihan Model (`Phishing URL Detection.ipynb`)

**Apa yang dibuat:**
1. Baca `phishing.csv` dan buang lajur `Index`.
2. Pisahkan ciri (`X`, 30 lajur) daripada label (`y`, lajur `class`).
3. Bahagi data: **80% latihan, 20% ujian** (`train_test_split`, `random_state=42`).
4. Latih dan bandingkan 6 model.
5. Simpan model terbaik ke `model.pkl` menggunakan `pickle.dump`.

**Keputusan perbandingan, ketepatan pada data ujian 20%:**

| Model | Ketepatan |
|---|---|
| **Gradient Boosting Classifier** | **97.4%** ← dipilih |
| Random Forest | 96.9% |
| Support Vector Machine | 96.4% |
| Decision Tree | 96.0% |
| Logistic Regression | 93.4% |
| Naive Bayes | 60.5% |

**Cara cerita:**
> *"Saya membandingkan enam algoritma. Gradient Boosting memberi ketepatan tertinggi, iaitu 97.4%
> pada data ujian, jadi model ini disimpan sebagai model.pkl dan digunakan dalam sistem."*

**Kenapa Gradient Boosting (jika ditanya):**
> *"Gradient Boosting membina banyak pokok keputusan secara berturutan. Setiap pokok baharu
> membetulkan kesilapan pokok sebelumnya. Ia sesuai untuk data jadual dengan ciri bernilai
> kategori seperti -1, 0 dan 1."*

---

## 3. Pengekstrakan Ciri (`feature.py`)

**Masalah yang diselesaikan:** model hanya faham 30 nombor, bukan URL. Jadi `feature.py` menukar
URL baharu kepada 30 nombor dengan **format yang sama** seperti dalam dataset.

### 3.1 `FeatureExtraction.__init__()`: [feature.py:106](feature.py#L106)

**Apa yang dibuat:**
1. Pecahkan URL: hostname, domain berdaftar (guna `tldextract`, cth. `www.ppj.gov.my` → `ppj.gov.my`).
2. Jalankan **4 carian rangkaian serentak** (`ThreadPoolExecutor`) supaya lebih pantas:
   - `_fetch_page()`: muat turun HTML halaman
   - `_resolve_dns()`: dapatkan alamat IP
   - `_lookup_registration()`: tarikh daftar domain (WHOIS, sandaran RDAP)
   - `_lookup_tranco()`: ranking trafik laman (Tranco)
3. Panggil 30 fungsi ciri **mengikut susunan lajur dalam `phishing.csv`**.

**Cara cerita:**
> *"Kelas FeatureExtraction menerima URL, mengumpul maklumat dari internet secara serentak, kemudian
> mengira 30 ciri dalam susunan yang sama dengan dataset latihan. Susunan ini penting kerana model
> dilatih mengikut susunan lajur tersebut."*

### 3.2 Fungsi carian rangkaian

| Fungsi | Baris | Penerangan |
|---|---|---|
| `_fetch_page()` | [181](feature.py#L181) | Muat turun halaman (had masa 10 saat). Jika sijil SSL tidak sah, cuba lagi tanpa verifikasi dan tandakan `ssl_invalid`. Jika `https://` gagal sepenuhnya (laman tiada HTTPS / timeout), cuba sekali lagi dengan `http://`. |
| `_check_tls()` | [215](feature.py#L215) | Jika laman menyekat bot (cth. Maybank2u), semak sijil HTTPS secara terus. |
| `_resolve_dns()` | [228](feature.py#L228) | Tukar nama domain kepada alamat IP. |
| `_lookup_registration()` | [232](feature.py#L232) | Cuba WHOIS dahulu. Jika disekat, guna RDAP (WHOIS melalui HTTPS). |
| `_lookup_tranco()` | [262](feature.py#L262) | Dapatkan ranking laman dari senarai Tranco (top 1 juta laman dunia). |

### 3.3 Fungsi bantuan

| Fungsi | Baris | Penerangan |
|---|---|---|
| `_host_is_ip()` | [279](feature.py#L279) | Semak sama ada hostname ialah alamat IP |
| `_is_external()` | [287](feature.py#L287) | Semak sama ada pautan menghala ke domain lain (pautan relatif dikira dalaman) |
| `is_reachable()` | [297](feature.py#L297) | True jika laman dapat dihubungi (HTML dimuat turun, atau sijil HTTPS sah). Jika False, ciri-ciri bernilai -1 hanya kerana tiada data, jadi `scanner.py` tidak memberi keputusan phishing. |
| `_content_blocked()` | [304](feature.py#L304) | Laman hidup tetapi menyekat bot. Ciri kandungan diberi nilai neutral. |
| `_ratio_class()` | [311](feature.py#L311) | Tukar peratus kepada 1/0/-1 mengikut nilai ambang |

### 3.4 Contoh fungsi ciri untuk ditunjukkan

**Ciri mudah: `UsingIp()`** [feature.py:326](feature.py#L326)
```python
def UsingIp(self):
    return -1 if self._host_is_ip() else 1
```
> *"Jika URL guna alamat IP seperti http://192.168.1.5/login, ia dianggap phishing (-1) kerana laman
> sah biasanya guna nama domain."*

**Ciri berasaskan peratus: `AnchorURL()`** [feature.py:416](feature.py#L416)
> *"Fungsi ini kira berapa peratus pautan dalam halaman yang kosong, '#', javascript, atau ke domain
> lain. Kurang 31% = legit, 31 hingga 67% = mencurigakan, lebih 67% = phishing. Laman phishing
> biasanya hanya meniru rupa laman asal, jadi banyak pautannya kosong atau menghala ke laman sebenar."*

**Ciri reputasi: `WebsiteTraffic()`** [feature.py:507](feature.py#L507)
> *"Dataset asal guna ranking Alexa, tetapi Alexa ditutup pada 2022. Saya ganti dengan Tranco, iaitu
> senarai ranking yang digunakan dalam penyelidikan keselamatan. Laman dalam top 100 ribu = legit,
> ada ranking = mencurigakan, tiada ranking = phishing."*

### 3.5 Servis luaran yang diganti (soalan biasa pensyarah)

| Ciri | Servis asal | Masalah | Pengganti |
|---|---|---|---|
| WebsiteTraffic | Alexa | Ditutup 2022 | Tranco |
| PageRank | checkpagerank.net | Tidak lagi beroperasi | Anggaran guna Tranco |
| GoogleIndex | Carian Google | Google sekat carian automatik | Ranking Tranco / halaman boleh dicapai |
| LinksPointingToPage | Data backlink | Tiada sumber percuma | Anggaran guna Tranco |
| AgeofDomain dll. | WHOIS port 43 | Sering disekat rangkaian | Sandaran RDAP melalui HTTPS |

---

## 4. Logik Imbasan (`scanner.py`)

### 4.1 `load_model()`: [scanner.py:39](scanner.py#L39)

**Apa yang dibuat:** muatkan `pickle/model.pkl` sekali sahaja semasa sistem bermula.
Kelas `SklearnUnpickler` ([baris 23](scanner.py#L23)) menyesuaikan model yang dilatih dengan
scikit-learn versi lama (1.3.2) supaya boleh digunakan dengan versi baharu (1.8.0).

> *"Model dilatih dengan scikit-learn versi lama. Kelas SklearnUnpickler memetakan nama kelas lama
> kepada yang baharu supaya model masih boleh dimuatkan tanpa perlu latih semula."*

### 4.2 `normalize_url()`: [scanner.py:70](scanner.py#L70)

**Apa yang dibuat:** tambah `https://` jika pengguna tidak menaipnya (cth. `www.ppj.gov.my`).

> *"Tanpa https://, Python tidak dapat mengenal pasti domain, jadi semua ciri gagal dan laman
> sah tersalah dianggap phishing. Fungsi ini menyelesaikan masalah itu."*

### 4.3 `scan_url_detailed()`: [scanner.py:84](scanner.py#L84) ⭐ **fungsi paling penting**

`scan_url()` ([scanner.py:79](scanner.py#L79)) ialah versi ringkas yang memanggil fungsi ini dan
memulangkan 3 nilai sahaja. `app.py` guna `scan_url_detailed()` kerana ia perlukan peratus phishing
untuk notifikasi emel.

**Apa yang dibuat:**
1. **Lapisan 1, Blacklist:** cari URL dalam jadual `Blacklist` (dengan dan tanpa `https://`).
2. **Lapisan 2, Keyword:** semak jika URL mengandungi kata kunci dalam jadual `Keywords`.
3. **Lapisan 3, Model ML:**
   ```python
   obj = FeatureExtraction(url)
   x = np.array(obj.getFeaturesList()).reshape(1, 30)
   y_pro_non_phishing = gbc.predict_proba(x)[0, 1]   # kebarangkalian legit
   ```
   - Jika laman **tidak dapat dihubungi** (`is_reachable()` = False, cth. timeout) → **UNVERIFIED**:
     tidak disekat dan tidak dimasukkan ke Blacklist, kerana ciri -1 di sini bermaksud *tiada data*,
     bukan bukti phishing
   - Kurang 50% legit → **PHISHING** (disekat)
   - 50% ke atas → **SELAMAT**
4. Pulangkan 4 nilai: `blocked` (True/False), mesej keputusan, lapisan yang mengesan
   (`Blacklist`/`Keyword`/`ML`/`Unverified`), dan `unsafe_percentage` (peratus phishing 0–100 daripada model ML;
   `None` jika dikesan oleh Blacklist/Keyword, laman Unverified, atau model gagal).

`should_auto_blacklist()` ([scanner.py:15](scanner.py#L15)) menentukan sama ada URL dimasukkan ke
Blacklist secara automatik: hanya jika lapisan **ML** mengesan phishing dengan keyakinan
**≥ 90%** (`AUTO_BLACKLIST_MIN`).

> *"Kenapa tiga lapisan? Blacklist dan Keyword sangat pantas dan tepat untuk ancaman yang sudah
> diketahui. Model ML pula menangkap URL phishing baharu yang belum ada dalam senarai. URL yang
> dikesan oleh ML dengan keyakinan 90% ke atas ditambah ke Blacklist secara automatik, jadi imbasan
> seterusnya lebih pantas. Had 90% ini penting: kesilapan sekali (cth. laman sah yang timeout) tidak
> akan menyekat URL itu selama-lamanya."*

---

## 5. Aplikasi Web (`app.py`)

### 5.1 Kawalan sesi dan akses

| Fungsi | Baris | Penerangan |
|---|---|---|
| `load_secret_key()` | [17](app.py#L17) | Ambil `secret_key` (untuk tandatangan cookie sesi) dari pemboleh ubah persekitaran `PHISHINGUARD_SECRET_KEY`, atau dari fail `.secret_key` yang dijana secara rawak pada kali pertama. Kunci tidak ditulis dalam kod. |
| `sync_user_role()` | [40](app.py#L40) | Dijalankan **sebelum setiap permintaan** (`@app.before_request`). Ambil role terkini dari database, jadi pengguna yang dinaikkan pangkat terus dapat akses admin tanpa log masuk semula. |
| `enforce_password_change()` | [56](app.py#L56) | Juga dijalankan sebelum setiap permintaan. Jika admin telah reset kata laluan pengguna, semua halaman (kecuali Change Password dan Logout) dihantar ke `/change_password` sehingga kata laluan ditukar. |
| `is_admin()` | [65](app.py#L65) | Semak sama ada pengguna semasa ialah admin. Digunakan di awal setiap fungsi admin. |

> *"Setiap fungsi admin bermula dengan semakan is_admin(). Jika bukan admin, pengguna dihantar
> semula ke halaman utama. Ini disahkan dalam ujian TestAccessControl."*

### 5.2 Halaman umum dan pengguna

| Route | Fungsi | Baris | Penerangan |
|---|---|---|---|
| `/`, `/landing` | `landing()` | [73](app.py#L73) | Halaman utama sebelum log masuk |
| `/signup` | `signup()` | [78](app.py#L78) | Daftar akaun. Tolak jika username sudah wujud. Jika berjaya, emel notifikasi dihantar kepada admin. |
| `/login` | `login()` | [98](app.py#L98) | Sahkan password dengan `db.verify_password()` (bandingkan dengan hash), simpan sesi. Jika kata laluan baru di-reset oleh admin, terus ke `/change_password`. |
| `/logout` | `logout()` | [148](app.py#L148) | Padam sesi |
| `/index` | `index()` | [132](app.py#L132) | Halaman Home + borang imbas URL. Admin lihat statistik keseluruhan, pengguna lihat statistik sendiri. |
| `/error` | `error()` | [609](app.py#L609) | **Terima URL untuk diimbas** → `scan_url_detailed()` → rekod aktiviti → emel admin jika 100% phishing → papar keputusan |
| `/profile` | `profile()` | [169](app.py#L169) | Profil pengguna, statistik imbasan dan butang Change Password |
| `/change_password` | `change_password()` | [183](app.py#L183) | Tukar kata laluan sendiri. Semak kata laluan semasa betul, kata laluan baharu sekurang-kurangnya 6 aksara, sama dengan pengesahan, dan berbeza daripada yang lama. |
| `/dashboard` | `dashboard()` | [215](app.py#L215) | Carta phishing vs legit, URL terkini |
| `/publishfeedback` | `publishfeedback()` | [115](app.py#L115) | Hantar maklum balas |
| `/feedback` | `feedback()` | [126](app.py#L126) | Senarai maklum balas komuniti |
| `/search` | `search()` | [274](app.py#L274) | Cari URL dalam sejarah imbasan. Pengguna hanya lihat rekod sendiri, admin lihat semua. |
| `/contact` | `contact()` | [155](app.py#L155) | Halaman Contact Us (maklumat diurus admin) |

### 5.3 Fungsi admin (Admin Panel)

| Route | Fungsi | Baris | Penerangan |
|---|---|---|---|
| `/admin_panel` | `admin_panel()` | [223](app.py#L223) | Panel dengan 6 tab: Users, Feedback, Activity, Blacklist, Keywords, Contact. Pautan `?tab=<nama>` (cth. `?tab=keywords`) terus membuka tab tersebut. |
| `/admin/update_role` | `admin_update_role()` | [366](app.py#L366) | Tukar role User ↔ Admin. Admin tidak boleh menukar role sendiri atau akaun `admin` utama, supaya sistem tidak terkunci tanpa admin. |
| `/admin/reset_password` | `admin_reset_password()` | [355](app.py#L355) | Tetapkan kata laluan sementara. Pengguna wajib menukarnya selepas log masuk. |
| `/admin/delete_user/<username>` | `delete_user()` | [246](app.py#L246) | Padam pengguna beserta aktiviti dan feedback miliknya |
| `/admin/delete_feedback/<id>` | `delete_feedback()` | [261](app.py#L261) | Padam satu feedback |
| `/admin/add_blacklist` | `add_blacklist()` | [299](app.py#L299) | Tambah URL ke blacklist |
| `/admin/remove_blacklist` | `remove_blacklist()` | [309](app.py#L309) | Buang URL dari blacklist |
| `/admin/keywords` | `admin_keywords()` | [323](app.py#L323) | Halaman berasingan untuk senarai kata kunci (masih boleh diakses). Paparan utama kini dalam tab **Keywords** di Admin Panel. |
| `/admin/add_keyword` | `add_keyword()` | [331](app.py#L331) | Tambah kata kunci (disimpan huruf kecil), kemudian kembali ke tab Keywords |
| `/admin/remove_keyword` | `remove_keyword()` | [341](app.py#L341) | Buang kata kunci (dengan pengesahan), kemudian kembali ke tab Keywords |
| `/admin/update_contact` | `admin_update_contact()` | [160](app.py#L160) | Kemas kini maklumat Contact Us |

### 5.4 Laporan (Export CSV dan PDF)

| Fungsi | Baris | Penerangan |
|---|---|---|
| `export_users()`, `export_activity()`, `export_feedback()`, `export_blacklist()` | [379](app.py#L379)–[594](app.py#L594) | Jana fail CSV (boleh dibuka dengan Excel) |
| `build_pdf_report()` | [416](app.py#L416) | **Satu fungsi untuk semua laporan PDF**: tajuk, ringkasan, jadual berwarna, nombor muka surat. Guna library `reportlab`. |
| `export_users_pdf()`, `export_feedback_pdf()`, `export_activity_pdf()`, `export_blacklist_pdf()` | [510](app.py#L510)–[564](app.py#L564) | Ambil data dari database dan hantar kepada `build_pdf_report()` |

> *"Semua laporan PDF menggunakan satu fungsi build_pdf_report supaya reka bentuknya seragam.
> Ini mengikut prinsip DRY, iaitu Don't Repeat Yourself."*

---

## 6. Database (`database.py`)

**Jenis:** SQLite, satu fail `database.db` tanpa perlu pelayan database.

### 6.1 Jadual

| Jadual | Kegunaan | Lajur utama |
|---|---|---|
| `users` | Akaun pengguna | username, email, password, name, age, role, must_change_password |
| `Activity` | Sejarah imbasan URL | username, url, urlDate, urlType (phishing/legit), blockedFlag, matchType |
| `Blacklist` | URL phishing yang diketahui | url, addedDate |
| `Keywords` | Kata kunci mencurigakan | word, addedDate |
| `feedback` | Maklum balas pengguna | username, comment, type, timestamp |
| `ContactInfo` | Maklumat Contact Us | key, value |

### 6.2 Fungsi

| Fungsi | Baris | Penerangan |
|---|---|---|
| `create_db()` | [13](database.py#L13) | Cipta semua jadual jika belum wujud, dan tambah lajur baharu pada database lama (migrasi automatik) |
| `hash_password()`, `verify_password()`, `is_password_hashed()` | [103](database.py#L103), [111](database.py#L111), [107](database.py#L107) | Kata laluan disimpan sebagai **hash scrypt dengan salt rawak** (werkzeug), bukan teks biasa |
| `insert_user()`, `get_user()` | [228](database.py#L228), [236](database.py#L236) | Daftar dan cari pengguna |
| `update_user_role()`, `reset_user_password()` | [221](database.py#L221), [153](database.py#L153) | Fungsi admin untuk pengguna. `reset_user_password()` juga menanda `must_change_password = 1`. |
| `change_user_password()`, `must_change_password()` | [162](database.py#L162), [171](database.py#L171) | Pengguna tukar kata laluan sendiri (tanda dibuang), dan semak sama ada pengguna wajib tukar kata laluan |
| `add_to_blacklist()`, `get_blacklist()` | [117](database.py#L117), [137](database.py#L137) | Blacklist (URL berulang diabaikan) |
| `add_keyword()`, `get_keywords()` | [127](database.py#L127), [145](database.py#L145) | Kata kunci |
| `log_activity()` | [304](database.py#L304) | Rekod setiap imbasan |
| `get_url_counts()`, `get_url_counts_each_user()` | [278](database.py#L278), [260](database.py#L260) | Statistik untuk dashboard |
| `add_feedback()`, `get_latest_comments()` | [312](database.py#L312), [244](database.py#L244) | Maklum balas |
| `get_contact_info()`, `update_contact_info()` | [197](database.py#L197), [209](database.py#L209) | Contact Us (nilai lalai jika belum ditetapkan) |

> *"Semua query guna parameter '?', bukan gabungan string, supaya sistem selamat daripada
> serangan SQL Injection."*

### 6.3 Keselamatan kata laluan

1. **Daftar / reset / tukar:** `insert_user()`, `reset_user_password()` dan `change_user_password()` panggil `hash_password()`.
   Database simpan nilai seperti `scrypt:32768:8:1$<salt>$<hash>`, bukan kata laluan sebenar.
2. **Log masuk:** `login()` panggil `verify_password()`, yang hash semula kata laluan yang ditaip
   dengan salt yang sama dan bandingkan hasilnya.
3. **Data lama:** `create_db()` tukar mana-mana kata laluan teks biasa kepada hash semasa aplikasi
   dimulakan. Pengguna sedia ada masih log masuk dengan kata laluan yang sama.
4. **Reset oleh admin:** admin hanya memberi kata laluan **sementara**. `reset_user_password()`
   menanda `must_change_password = 1`, jadi selepas log masuk pengguna wajib menukarnya di
   `/change_password` sebelum boleh guna halaman lain. Dengan cara ini hanya pengguna sendiri yang
   tahu kata laluan akhir akaunnya. Admin pun tidak tahu.

**Aliran reset dan tukar kata laluan:**

```
 Admin Panel → Reset Password (kata laluan sementara)
            │   must_change_password = 1
            ▼
 Pengguna log masuk dengan kata laluan sementara
            │
            ▼
 enforce_password_change() → halaman lain dihalang
            │
            ▼
 /change_password → semak kata laluan semasa, ≥ 6 aksara,
            │       pengesahan sama, berbeza dari yang lama
            │   must_change_password = 0
            ▼
 Profile: "Password changed successfully."
```

> *"Hash ialah fungsi sehala: kata laluan tidak boleh diterbalikkan daripada hash. Setiap hash ada
> salt rawak, jadi dua pengguna dengan kata laluan sama mendapat hash berbeza. Jika database bocor,
> penyerang tidak dapat terus melihat kata laluan pengguna, dan hash itu sendiri tidak boleh
> digunakan untuk log masuk."*

---

## 7. Notifikasi Emel Admin (`notifier.py`)

**Apa yang dibuat:** hantar emel teks biasa kepada admin melalui **Gmail SMTP** (`smtplib`,
port 587 dengan STARTTLS) bagi dua peristiwa:

| Peristiwa | Dipanggil dari | Fungsi dalam `notifier.py` |
|---|---|---|
| Pengguna baharu berjaya mendaftar | `signup()` [app.py:92](app.py#L92) | `notify_new_user()` [notifier.py:77](notifier.py#L77) |
| Model ML kesan URL **100% phishing** | `error()` [app.py:620-621](app.py#L620-L621) | `notify_phishing_detected()` [notifier.py:101](notifier.py#L101) |

### 7.1 Fungsi

| Fungsi | Baris | Penerangan |
|---|---|---|
| `load_config()` | [29](notifier.py#L29) | Baca tetapan dari fail `.email_config` (format `KEY=VALUE`). Pemboleh ubah persekitaran diutamakan jika ada. |
| `_send()` | [46](notifier.py#L46) | Bina `EmailMessage`, sambung ke SMTP, log masuk dan hantar. Sebarang ralat ditangkap dan hanya dicetak ke konsol. |
| `send_admin_email()` | [64](notifier.py#L64) | Semak tetapan lengkap. Jika tidak lengkap, langkau secara senyap. Jika lengkap, hantar dalam **thread berasingan** (`threading.Thread`). |
| `notify_new_user()` | [77](notifier.py#L77) | Emel butiran pengguna baharu: nama, username, emel, umur, masa daftar |
| `notify_phishing_detected()` | [101](notifier.py#L101) | Emel amaran: pengguna, URL, keputusan, kaedah pengesanan, masa imbas |

### 7.2 Tetapan (`.email_config`)

| Tetapan | Penerangan |
|---|---|
| `PHISHINGUARD_SMTP_USER` | Akaun Gmail penghantar |
| `PHISHINGUARD_SMTP_PASSWORD` | **Gmail App Password** 16 aksara (bukan kata laluan Gmail biasa; perlu 2-Step Verification) |
| `PHISHINGUARD_ADMIN_EMAIL` | Peti emel admin yang menerima notifikasi |
| `PHISHINGUARD_SMTP_HOST`, `PHISHINGUARD_SMTP_PORT` | Pilihan, lalai `smtp.gmail.com` dan `587` |

Salin `.email_config.example` kepada `.email_config` dan isi nilainya. Fail `.email_config`
disenaraikan dalam `.gitignore` supaya kata laluan tidak masuk ke repositori.

**Cara cerita:**
> *"Admin dimaklumkan melalui emel apabila ada pengguna baharu mendaftar, dan apabila model ML
> mengesan URL yang 100% phishing. Saya hadkan kepada 100% supaya admin tidak dibanjiri emel. Padanan
> Blacklist dan Keyword tidak dihantar kerana URL itu memang sudah diketahui. Emel dihantar dalam
> thread berasingan, jadi pengguna tidak perlu menunggu pelayan SMTP. Jika tetapan tiada atau
> internet terputus, sistem tetap berfungsi seperti biasa dan ralat hanya dicetak di konsol."*

---

## 8. Ujian Automatik (`tests/test_phishinguard.py`)

### Cara jalankan semasa demo

```bash
python -m unittest discover -s tests -v
```

Keputusan dijangka: **`Ran 114 tests ... OK (skipped=2)`** dan **ketepatan model 98.61%**.

Untuk ujian dalam talian juga (imbas Wikipedia dan PPJ sebenar):
```powershell
$env:PHISHINGUARD_ONLINE = "1"; python -m unittest discover -s tests -v
```

### 12 kumpulan ujian

| Kumpulan | Apa yang diuji |
|---|---|
| `TestModelDataset` | Dataset ada 30 ciri, model dimuat, ketepatan ≥ 95% |
| `TestFeatureExtraction` | Setiap ciri bagi nilai betul (cth. URL dengan IP → -1, `microsoft.com` bukan pemendek URL) |
| `TestScanner` | 3 lapisan berfungsi, blacklist disemak sebelum ML, laman tidak dapat dihubungi → Unverified (bukan phishing), blacklist automatik hanya untuk ML ≥ 90% |
| `TestDatabase` | Simpan dan baca pengguna, hash kata laluan (salt, migrasi data lama), blacklist, keyword, aktiviti, feedback |
| `TestAuthentication` | Daftar, username berulang, log masuk betul/salah, kata laluan di-hash, `secret_key` tidak dalam kod, log keluar |
| `TestAccessControl` | Pengguna biasa **tidak boleh** guna mana-mana fungsi admin |
| `TestAdminFunctions` | Tukar role, padam pengguna, reset password, blacklist, keyword (termasuk tab Keywords dalam Admin Panel), contact |
| `TestUserFeatures` | Imbas URL, URL Unverified / padanan Keyword tidak dimasukkan ke Blacklist, feedback, carian (pengguna hanya lihat rekod sendiri) |
| `TestChangePassword` | Reset oleh admin menanda akaun, log masuk selepas reset dibawa ke Change Password, halaman lain dihalang, tukar berjaya, kata laluan semasa salah, pengesahan tidak sama, terlalu pendek / sama dengan lama, butang di Profile |
| `TestExports` | Semua CSV dan PDF dijana dengan betul |
| `TestNotifications` | Emel dihantar semasa daftar (tiada emel jika username berulang), emel dihantar untuk URL 100% phishing sahaja (bukan < 100% atau padanan Blacklist), tetapan tiada → dilangkau, SMTP gagal → pendaftaran tetap berjaya |
| `TestOnline` | (Pilihan) imbas laman sebenar melalui internet |

> *"Ujian menggunakan database sementara supaya data sebenar tidak terusik, dan sambungan internet
> disimulasikan supaya ujian boleh dijalankan di mana-mana. Pelayan SMTP juga disimulasikan, jadi
> tiada emel sebenar dihantar semasa ujian. Ketepatan model 98.61% ialah pada
> keseluruhan dataset. Ketepatan pada data ujian 20% yang tidak pernah dilihat model ialah 97.4%."*

---

## 9. Soalan yang Mungkin Ditanya Pensyarah

**S: Kenapa ketepatan dalam ujian (98.6%) berbeza daripada notebook (97.4%)?**
> 97.4% ialah ketepatan pada 20% data ujian yang tidak digunakan semasa latihan. Itulah ukuran
> sebenar prestasi model. 98.6% diukur pada keseluruhan dataset, termasuk data latihan, jadi
> nilainya lebih tinggi.

**S: Kenapa model kadang-kadang tersilap pada URL phishing sebenar?**
> Dataset dibina sekitar 2015. Phishing moden selalu guna domain lama yang digodam, atau HTTPS
> percuma (Let's Encrypt). Laman begini nampak legit pada ciri dataset. Sebab itu sistem ada lapisan
> Blacklist dan Keyword, dan URL yang dikesan oleh ML (≥ 90%) ditambah ke Blacklist secara automatik.

**S: Bagaimana jika internet tiada atau servis luaran tidak dapat dihubungi?**
> Setiap carian rangkaian ada had masa. Jika gagal, ciri berkaitan diberi nilai neutral (0) atau
> -1. Sistem tetap memberi keputusan dan tidak tergantung. Jika halaman itu sendiri langsung tidak
> dapat dihubungi, keputusan ialah **Unverified** (bukan phishing), kerana model tidak boleh
> menilai laman tanpa data.

**S: Laman sah tanpa HTTPS, atau laman yang lambat (cth. ppj.gov.my), adakah akan dikira phishing?**
> Tidak. Jika `https://` gagal, sistem cuba semula dengan `http://` supaya kandungan laman masih
> dianalisis. Ketiadaan HTTPS hanya satu daripada 30 ciri. Jika laman langsung tidak dapat dihubungi,
> keputusan ialah Unverified dan URL itu tidak dimasukkan ke Blacklist.

**S: Bagaimana laman bank yang menyekat bot (cth. Maybank2u) tidak tersalah disekat?**
> Jika halaman gagal dimuat turun tetapi sijil HTTPS laman itu sah, sistem tahu laman itu hidup
> dan hanya menyekat bot. Ciri kandungan diberi nilai neutral, bukan nilai phishing
> (`_content_blocked()` dan `_check_tls()` dalam `feature.py`).

**S: Kenapa notifikasi emel hanya untuk URL 100% phishing?**
> Supaya admin hanya menerima amaran yang paling pasti dan tidak dibanjiri emel. URL yang dikesan
> oleh Blacklist atau Keyword tidak dihantar kerana ia ancaman yang sudah diketahui. Semua imbasan
> tetap direkod dalam tab Activity di Admin Panel.

**S: Kenapa tiada "Forgot Password" melalui emel?**
> Pengguna yang lupa kata laluan menghubungi admin, dan admin beri kata laluan sementara. Sistem
> memaksa pengguna menukarnya pada log masuk seterusnya, jadi admin tidak tahu kata laluan akhir.
> Forgot Password melalui emel memerlukan token reset sekali guna dan pelayan SMTP. Ia boleh
> ditambah sebagai penambahbaikan masa depan.

**S: Kenapa guna Gmail App Password, bukan kata laluan Gmail biasa?**
> Google tidak membenarkan aplikasi log masuk SMTP dengan kata laluan biasa. App Password ialah kata
> laluan khas 16 aksara untuk satu aplikasi sahaja, dan boleh dibatalkan tanpa menukar kata laluan
> akaun. Ia disimpan dalam `.email_config` yang tidak dimasukkan ke git.

**S: Apakah kelemahan keselamatan sistem ini?** *(jawab dengan jujur. Ini menunjukkan kefahaman.)*
> - **Sudah dibaiki:** kata laluan kini di-hash (scrypt + salt), dan `secret_key` tidak lagi ditulis
>   dalam kod (diambil dari pemboleh ubah persekitaran atau fail `.secret_key` yang dijana rawak).
>   Kata laluan emel juga disimpan di luar kod (`.email_config`).
> - Tiada had cubaan log masuk (brute force) dan tiada perlindungan CSRF pada borang.
>   Penambahbaikan: Flask-Limiter dan Flask-WTF.
> - Aplikasi dijalankan dengan `debug=True`. Untuk pelayan sebenar, matikan debug dan guna HTTPS.
> - Model dilatih dengan dataset lama. Penambahbaikan: latih semula dengan data phishing terkini
>   (cth. dari PhishTank atau OpenPhish).

**S: Kenapa guna Flask dan SQLite?**
> Flask ringan dan mudah untuk aplikasi Python yang menggunakan model ML, kerana model boleh
> dimuatkan terus dalam proses yang sama. SQLite tidak memerlukan pelayan database, jadi sesuai
> untuk prototaip dan mudah dipasang.

---

## 10. Cadangan Urutan Demo (10–15 minit)

1. **Pengenalan** (1 min): masalah phishing, objektif sistem. Tunjuk rajah aliran di Bahagian 0.
2. **Dataset dan model** (2 min): buka `phishing.csv`, tunjuk 30 lajur. Buka notebook, tunjuk
   jadual perbandingan model.
3. **Demo sistem** (5 min):
   - Log masuk sebagai pengguna biasa, imbas `www.ppj.gov.my` → **selamat**
   - Imbas URL dengan IP, cth. `http://192.168.1.1/login` → lihat keputusan
   - Admin Panel: tambah URL ke Blacklist, imbas semula → **disekat oleh lapisan Blacklist**
   - Admin Panel → tab Keywords: tambah kata kunci (cth. `Verify-Bank`, disimpan sebagai `verify-bank`), imbas URL yang mengandunginya → **disekat oleh lapisan Keyword**, kemudian buang kata kunci itu
   - Tukar role pengguna, export laporan PDF
   - Reset kata laluan pengguna → log masuk sebagai pengguna itu → **dipaksa tukar kata laluan**
   - Daftar akaun baharu → tunjuk **emel notifikasi** yang diterima admin (pastikan `.email_config`
     sudah diisi dan rangkaian tidak menyekat port 587)
4. **Terangkan kod** (4 min): `scan_url()` dalam `scanner.py` dahulu, kemudian `feature.py`
   (tunjuk 1–2 ciri sebagai contoh).
5. **Ujian** (1 min): jalankan `python -m unittest discover -s tests -v`, tunjuk **114 ujian lulus**.
6. **Kelemahan dan penambahbaikan masa depan** (1 min): rujuk soalan kelemahan dalam Bahagian 9.
