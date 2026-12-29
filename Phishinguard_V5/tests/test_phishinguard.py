"""
Ujian automatik PhishinGuard
============================

Cara jalankan (dari folder projek, dengan virtual environment aktif):

    python -m unittest discover -s tests -v

Ujian ini:
- Menggunakan DATABASE SEMENTARA - database.db sebenar TIDAK diubah.
- Tidak memerlukan internet: sambungan rangkaian dalam feature.py disimulasikan (mock).
- Ujian dalam talian (imbas laman sebenar) hanya dijalankan jika pemboleh ubah
  PHISHINGUARD_ONLINE=1 ditetapkan:
      Windows CMD :  set PHISHINGUARD_ONLINE=1
      PowerShell  :  $env:PHISHINGUARD_ONLINE = "1"

Kumpulan ujian:
  1. TestModelDataset      - model ML dan dataset Kaggle (30 ciri)
  2. TestFeatureExtraction - pengiraan 30 ciri URL (feature.py)
  3. TestScanner           - 3 lapisan imbasan: Blacklist -> Keyword -> ML (scanner.py)
  4. TestDatabase          - fungsi database (database.py)
  5. TestAuthentication    - daftar, log masuk, log keluar
  6. TestAccessControl     - pengguna biasa tidak boleh guna fungsi admin
  7. TestAdminFunctions    - role, padam pengguna, reset password, blacklist, keyword, contact
  8. TestUserFeatures      - imbas URL, feedback, carian, dashboard, profil
     TestChangePassword    - wajib tukar kata laluan selepas admin reset, tukar dari profil
  9. TestExports           - export CSV dan PDF
 10. TestNotifications     - notifikasi emel admin (daftar pengguna, URL 100% phishing)
 11. TestOnline            - (pilihan) imbas laman sebenar melalui internet
"""

import datetime
import os
import shutil
import sys
import tempfile
import types
import unittest
import warnings
from unittest import mock

warnings.filterwarnings('ignore')

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

import numpy as np
import pandas as pd

import database as db
import scanner
import feature
import notifier
import app as app_module

app = app_module.app

FEATURE_NAMES = [
    'UsingIP', 'LongURL', 'ShortURL', 'Symbol@', 'Redirecting//', 'PrefixSuffix-', 'SubDomains',
    'HTTPS', 'DomainRegLen', 'Favicon', 'NonStdPort', 'HTTPSDomainURL', 'RequestURL', 'AnchorURL',
    'LinksInScriptTags', 'ServerFormHandler', 'InfoEmail', 'AbnormalURL', 'WebsiteForwarding',
    'StatusBarCust', 'DisableRightClick', 'UsingPopupWindow', 'IframeRedirection', 'AgeofDomain',
    'DNSRecording', 'WebsiteTraffic', 'PageRank', 'GoogleIndex', 'LinksPointingToPage', 'StatsReport',
]
IDX = {name: i for i, name in enumerate(FEATURE_NAMES)}

_TMP_DIR = None
_ORIGINAL_DB = db.DATABASE
_ORIGINAL_SCANNER_DB = scanner.DATABASE
_SMTP_PATCH = None
DATASET = None
PHISHING_ROW = None
LEGIT_ROW = None


def setUpModule():
    """Halakan semua modul ke database sementara dan sediakan sampel dataset."""
    global _TMP_DIR, DATASET, PHISHING_ROW, LEGIT_ROW, _SMTP_PATCH
    warnings.simplefilter('ignore')   # unittest menetapkan semula penapis amaran; senyapkan amaran scikit-learn
    _TMP_DIR = tempfile.mkdtemp(prefix='phishinguard_test_')
    test_db = os.path.join(_TMP_DIR, 'test.db')
    db.DATABASE = test_db
    scanner.DATABASE = test_db
    app.config['TESTING'] = True
    # Jangan sekali-kali hantar emel sebenar semasa ujian (walaupun .email_config wujud)
    _SMTP_PATCH = mock.patch.object(notifier.smtplib, 'SMTP')
    _SMTP_PATCH.start()
    notifier.SEND_IN_BACKGROUND = False

    DATASET = pd.read_csv(os.path.join(PROJECT_DIR, 'phishing.csv'))
    X = DATASET.drop(columns=['Index', 'class']).values
    y = DATASET['class'].values
    pred = scanner.gbc.predict(X)
    # Ambil satu rekod phishing dan satu rekod legit yang diramal dengan betul oleh model
    PHISHING_ROW = X[np.where((y == -1) & (pred == -1))[0][0]].tolist()
    LEGIT_ROW = X[np.where((y == 1) & (pred == 1))[0][0]].tolist()


def tearDownModule():
    _SMTP_PATCH.stop()
    notifier.SEND_IN_BACKGROUND = True
    db.DATABASE = _ORIGINAL_DB
    scanner.DATABASE = _ORIGINAL_SCANNER_DB
    shutil.rmtree(_TMP_DIR, ignore_errors=True)


def reset_database():
    """Kosongkan database sementara dan cipta semula semua jadual.
    (Jadual dibuang, bukan fail - Windows tidak benarkan fail yang sedang dibuka dipadam.)"""
    import sqlite3
    conn = sqlite3.connect(db.DATABASE)
    tables = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
    for t in tables:
        conn.execute(f'DROP TABLE IF EXISTS "{t}"')
    conn.commit()
    conn.close()
    db.create_db()


def fake_feature_extractor(vector):
    """Ganti FeatureExtraction dengan versi palsu yang pulangkan vektor ciri tetap (tanpa internet)."""
    class FakeFE:
        def __init__(self, url):
            self.url = url

        def getFeaturesList(self):
            return list(vector)
    return FakeFE


def make_features(url, html=None, ip='93.184.216.34', tls=None, tranco_rank=None,
                  tranco_available=True, creation=None, expiration=None, whois_domain=None):
    """Bina FeatureExtraction tanpa internet: semua carian rangkaian diganti dengan nilai ujian.
    html=None bermaksud halaman gagal dimuat turun."""

    def fake_fetch(self):
        if html is not None:
            self.response = types.SimpleNamespace(text=html, url=url, history=[], ok=True, status_code=200)
            self.page_ok = True
            self.html = html
            self.soup = feature.BeautifulSoup(html, 'html.parser')
        else:
            self.tls_status = tls

    def fake_dns(self):
        self.ip_address = ip

    def fake_registration(self):
        self.creation_date = creation
        self.expiration_date = expiration
        self.whois_domain = whois_domain
        self.whois_available = creation is not None or whois_domain is not None

    def fake_tranco(self):
        self.tranco_rank = tranco_rank
        self.tranco_available = tranco_available

    with mock.patch.object(feature.FeatureExtraction, '_fetch_page', fake_fetch), \
         mock.patch.object(feature.FeatureExtraction, '_resolve_dns', fake_dns), \
         mock.patch.object(feature.FeatureExtraction, '_lookup_registration', fake_registration), \
         mock.patch.object(feature.FeatureExtraction, '_lookup_tranco', fake_tranco):
        return feature.FeatureExtraction(url)


class AppTestCase(unittest.TestCase):
    """Asas untuk ujian aplikasi web: database baharu + beberapa pengguna contoh."""

    def setUp(self):
        reset_database()
        db.insert_user('admin', 'admin@test.my', 'adminpass', 'Admin', 30)
        db.insert_user('ali', 'ali@test.my', 'alipass', 'Ali Abu', 22)
        db.insert_user('siti', 'siti@test.my', 'sitipass', 'Siti Aminah', 25)
        self.client = app.test_client()

    def login_as(self, username, client=None):
        client = client or self.client
        with client.session_transaction() as s:
            s['username'] = username
        return client

    def new_client(self, username=None):
        c = app.test_client()
        if username:
            self.login_as(username, c)
        return c


# ======================================================================
# 1. Model ML dan dataset
# ======================================================================
class TestModelDataset(unittest.TestCase):

    def test_dataset_has_30_features(self):
        """Dataset Kaggle mempunyai 30 ciri + lajur class."""
        features = [c for c in DATASET.columns if c not in ('Index', 'class')]
        self.assertEqual(len(features), 30)
        self.assertEqual(features, FEATURE_NAMES)

    def test_dataset_labels(self):
        """Label dataset hanya 1 (legit) dan -1 (phishing)."""
        self.assertEqual(set(DATASET['class'].unique()), {1, -1})
        self.assertGreater(len(DATASET), 11000)

    def test_model_loaded(self):
        """Model Gradient Boosting berjaya dimuat dari pickle/model.pkl."""
        self.assertIsNotNone(scanner.gbc)
        self.assertEqual(type(scanner.gbc).__name__, 'GradientBoostingClassifier')

    def test_model_expects_30_features(self):
        self.assertEqual(scanner.gbc.n_features_in_, 30)

    def test_model_accuracy_on_dataset(self):
        """Ketepatan model pada dataset Kaggle mestilah sekurang-kurangnya 95%."""
        X = DATASET.drop(columns=['Index', 'class']).values
        y = DATASET['class'].values
        accuracy = (scanner.gbc.predict(X) == y).mean()
        print(f'\n      Ketepatan model pada phishing.csv: {accuracy:.2%}')
        self.assertGreaterEqual(accuracy, 0.95)


# ======================================================================
# 2. Pengekstrakan 30 ciri URL (feature.py)
# ======================================================================
class TestFeatureExtraction(unittest.TestCase):

    LEGIT_HTML = ('<html><head><link rel="icon" href="/favicon.ico">'
                  '<script src="/app.js"></script></head><body>'
                  '<a href="/about">About</a><a href="/news">News</a><a href="/contact">Contact</a>'
                  '<img src="/logo.png"><form action="/search"></form></body></html>')

    def f(self, fe, name):
        return fe.getFeaturesList()[IDX[name]]

    def test_returns_30_features(self):
        fe = make_features('https://www.example.com', html=self.LEGIT_HTML)
        values = fe.getFeaturesList()
        self.assertEqual(len(values), 30)
        self.assertTrue(all(v in (-1, 0, 1) for v in values))

    def test_using_ip(self):
        self.assertEqual(self.f(make_features('http://192.168.10.5/login'), 'UsingIP'), -1)
        self.assertEqual(self.f(make_features('https://www.example.com'), 'UsingIP'), 1)

    def test_long_url(self):
        self.assertEqual(self.f(make_features('https://a.com/x'), 'LongURL'), 1)
        self.assertEqual(self.f(make_features('https://example.com/' + 'a' * 40), 'LongURL'), 0)
        self.assertEqual(self.f(make_features('https://example.com/' + 'a' * 80), 'LongURL'), -1)

    def test_short_url_service(self):
        self.assertEqual(self.f(make_features('https://bit.ly/3abcd'), 'ShortURL'), -1)
        # 'microsoft.com' mengandungi 't.co' dalam teks - TIDAK boleh dikesan sebagai pemendek URL
        self.assertEqual(self.f(make_features('https://www.microsoft.com'), 'ShortURL'), 1)

    def test_at_symbol(self):
        self.assertEqual(self.f(make_features('https://bank.com@evil.com'), 'Symbol@'), -1)

    def test_double_slash_redirect(self):
        self.assertEqual(self.f(make_features('https://a.com//http://evil.com'), 'Redirecting//'), -1)
        self.assertEqual(self.f(make_features('https://a.com/path'), 'Redirecting//'), 1)

    def test_prefix_suffix_dash(self):
        self.assertEqual(self.f(make_features('https://pay-pal-secure.com'), 'PrefixSuffix-'), -1)

    def test_subdomains(self):
        # ccTLD .my dibuang sebelum kira titik: ppj.gov.my -> legit
        self.assertEqual(self.f(make_features('https://www.ppj.gov.my'), 'SubDomains'), 1)
        self.assertEqual(self.f(make_features('https://a.b.c.example.com'), 'SubDomains'), -1)

    def test_https(self):
        self.assertEqual(self.f(make_features('https://example.com', html='<html></html>'), 'HTTPS'), 1)
        self.assertEqual(self.f(make_features('http://example.com', html='<html></html>'), 'HTTPS'), -1)

    def test_non_standard_port(self):
        self.assertEqual(self.f(make_features('http://example.com:8080/'), 'NonStdPort'), -1)
        self.assertEqual(self.f(make_features('https://example.com/'), 'NonStdPort'), 1)

    def test_https_token_in_domain(self):
        self.assertEqual(self.f(make_features('http://https-paypal.com'), 'HTTPSDomainURL'), -1)

    def test_favicon_from_other_domain(self):
        html = '<html><head><link rel="icon" href="https://evil.com/f.ico"></head></html>'
        self.assertEqual(self.f(make_features('https://example.com', html=html), 'Favicon'), -1)
        self.assertEqual(self.f(make_features('https://example.com', html=self.LEGIT_HTML), 'Favicon'), 1)

    def test_anchor_url(self):
        bad = '<a href="#">1</a><a href="javascript:void(0)">2</a><a href="https://evil.com">3</a>'
        self.assertEqual(self.f(make_features('https://example.com', html=bad), 'AnchorURL'), -1)
        # Pautan relatif (/about) ialah pautan dalaman - selamat
        self.assertEqual(self.f(make_features('https://example.com', html=self.LEGIT_HTML), 'AnchorURL'), 1)

    def test_server_form_handler(self):
        blank = '<form action="about:blank"></form>'
        external = '<form action="https://collector.evil.com/save"></form>'
        self.assertEqual(self.f(make_features('https://example.com', html=blank), 'ServerFormHandler'), -1)
        self.assertEqual(self.f(make_features('https://example.com', html=external), 'ServerFormHandler'), 0)
        self.assertEqual(self.f(make_features('https://example.com', html=self.LEGIT_HTML), 'ServerFormHandler'), 1)

    def test_info_email(self):
        html = '<form action="mailto:thief@evil.com"></form>'
        self.assertEqual(self.f(make_features('https://example.com', html=html), 'InfoEmail'), -1)
        self.assertEqual(self.f(make_features('https://example.com', html=self.LEGIT_HTML), 'InfoEmail'), 1)

    def test_disable_right_click(self):
        html = '<script>if (event.button == 2) { return false; }</script>'
        self.assertEqual(self.f(make_features('https://example.com', html=html), 'DisableRightClick'), -1)

    def test_hidden_iframe(self):
        html = '<iframe src="https://evil.com" width="0" height="0"></iframe>'
        self.assertEqual(self.f(make_features('https://example.com', html=html), 'IframeRedirection'), -1)

    def test_age_of_domain(self):
        now = datetime.datetime.now()
        new = make_features('https://example.com', creation=now - datetime.timedelta(days=60))
        old = make_features('https://example.com', creation=now - datetime.timedelta(days=5 * 365))
        self.assertEqual(self.f(new, 'AgeofDomain'), -1)
        self.assertEqual(self.f(old, 'AgeofDomain'), 1)

    def test_dns_record(self):
        self.assertEqual(self.f(make_features('https://example.com', ip='1.2.3.4'), 'DNSRecording'), 1)
        self.assertEqual(self.f(make_features('https://example.com', ip=None), 'DNSRecording'), -1)

    def test_website_traffic_tranco(self):
        self.assertEqual(self.f(make_features('https://example.com', tranco_rank=50), 'WebsiteTraffic'), 1)
        self.assertEqual(self.f(make_features('https://example.com', tranco_rank=500000), 'WebsiteTraffic'), 0)
        self.assertEqual(self.f(make_features('https://example.com', tranco_rank=None), 'WebsiteTraffic'), -1)
        # Servis Tranco tidak dapat dihubungi -> neutral
        self.assertEqual(self.f(make_features('https://example.com', tranco_available=False), 'WebsiteTraffic'), 0)

    def test_stats_report_known_bad_host(self):
        self.assertEqual(self.f(make_features('http://login.at.ua/x'), 'StatsReport'), -1)

    def test_free_hosting_subdomain_is_own_domain(self):
        """Subdomain di platform hosting percuma dinilai sebagai domain tersendiri."""
        self.assertEqual(make_features('https://evil.weebly.com').registered_domain, 'evil.weebly.com')
        self.assertEqual(make_features('https://evil.github.io').registered_domain, 'evil.github.io')
        self.assertEqual(make_features('https://www.ppj.gov.my').registered_domain, 'ppj.gov.my')

    def test_bot_blocked_site_gets_neutral_content_features(self):
        """Laman hidup dengan HTTPS sah tetapi sekat bot (cth. bank): ciri kandungan neutral."""
        fe = make_features('https://www.bank.com.my', html=None, tls='valid')
        self.assertEqual(self.f(fe, 'HTTPS'), 1)
        self.assertEqual(self.f(fe, 'AnchorURL'), 0)

    def test_dead_site_content_features_phishing(self):
        """Laman mati / tiada HTTPS: ciri kandungan kekal -1."""
        fe = make_features('https://dead-phish.com', html=None, tls=None, ip=None)
        self.assertEqual(self.f(fe, 'HTTPS'), -1)
        self.assertEqual(self.f(fe, 'AnchorURL'), -1)


# ======================================================================
# 3. Scanner: Blacklist -> Keyword -> ML
# ======================================================================
class TestScanner(unittest.TestCase):

    def setUp(self):
        reset_database()

    def test_normalize_url_adds_https(self):
        self.assertEqual(scanner.normalize_url('www.ppj.gov.my'), 'https://www.ppj.gov.my')
        self.assertEqual(scanner.normalize_url('  http://a.com '), 'http://a.com')
        self.assertEqual(scanner.normalize_url('https://a.com'), 'https://a.com')

    def test_layer1_blacklist(self):
        db.add_to_blacklist('evil-site.com/login')
        for url in ('evil-site.com/login', 'https://evil-site.com/login'):
            blocked, label, match = scanner.scan_url(url)
            self.assertTrue(blocked)
            self.assertEqual(match, 'Blacklist')
            self.assertIn('BLACKLISTED', label)

    def test_layer2_keyword(self):
        db.add_keyword('verify-account')
        blocked, label, match = scanner.scan_url('https://example.com/verify-account')
        self.assertTrue(blocked)
        self.assertEqual(match, 'Keyword')
        self.assertIn('verify-account', label)

    def test_layer3_ml_detects_phishing(self):
        with mock.patch.object(scanner, 'FeatureExtraction', fake_feature_extractor(PHISHING_ROW)):
            blocked, label, match = scanner.scan_url('https://some-phish.com')
        self.assertTrue(blocked)
        self.assertEqual(match, 'ML')
        self.assertIn('unsafe', label)

    def test_layer3_ml_detects_legit(self):
        with mock.patch.object(scanner, 'FeatureExtraction', fake_feature_extractor(LEGIT_ROW)):
            blocked, label, match = scanner.scan_url('https://www.example.com')
        self.assertFalse(blocked)
        self.assertEqual(match, 'ML')
        self.assertIn('safe', label)

    def test_blacklist_checked_before_ml(self):
        """URL dalam blacklist disekat walaupun model ML kata selamat."""
        db.add_to_blacklist('www.example.com')
        with mock.patch.object(scanner, 'FeatureExtraction', fake_feature_extractor(LEGIT_ROW)):
            blocked, _, match = scanner.scan_url('www.example.com')
        self.assertTrue(blocked)
        self.assertEqual(match, 'Blacklist')

    def test_unreachable_site_is_unverified_not_phishing(self):
        """Laman tidak dapat dihubungi (timeout/mati): bukan phishing, tetapi 'Unverified'."""
        class Unreachable(fake_feature_extractor(PHISHING_ROW)):
            def is_reachable(self):
                return False
        with mock.patch.object(scanner, 'FeatureExtraction', Unreachable):
            blocked, label, match, pct = scanner.scan_url_detailed('https://slow-site.com')
        self.assertFalse(blocked)
        self.assertEqual(match, 'Unverified')
        self.assertIsNone(pct)
        self.assertIn('cannot be verified', label)

    def test_auto_blacklist_only_confident_ml(self):
        self.assertTrue(scanner.should_auto_blacklist(True, 'ML', 100))
        self.assertTrue(scanner.should_auto_blacklist(True, 'ML', 90))
        self.assertFalse(scanner.should_auto_blacklist(True, 'ML', 60))
        self.assertFalse(scanner.should_auto_blacklist(True, 'Keyword', None))
        self.assertFalse(scanner.should_auto_blacklist(False, 'Unverified', None))

    def test_model_missing_is_handled(self):
        with mock.patch.object(scanner, 'gbc', None):
            blocked, label, _ = scanner.scan_url('https://example.com')
        self.assertFalse(blocked)
        self.assertIn('Detection engine error', label)


# ======================================================================
# 4. Database
# ======================================================================
class TestDatabase(unittest.TestCase):

    def setUp(self):
        reset_database()

    def test_tables_created(self):
        conn = db.get_db_connection()
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        conn.close()
        for t in ('users', 'feedback', 'Activity', 'Blacklist', 'Keywords'):
            self.assertIn(t, tables)

    def test_insert_and_get_user(self):
        db.insert_user('ali', 'ali@test.my', 'pw', 'Ali', 20)
        user = db.get_user('ali')
        self.assertEqual(user[1], 'ali')
        self.assertEqual(user[6], 'user')     # role lalai
        self.assertIsNone(db.get_user('tiada'))

    def test_update_role_and_reset_password(self):
        db.insert_user('ali', 'ali@test.my', 'pw', 'Ali', 20)
        db.update_user_role('ali', 'admin')
        db.reset_user_password('ali', 'baru123')
        user = db.get_user('ali')
        self.assertEqual(user[6], 'admin')
        self.assertTrue(db.verify_password(user[3], 'baru123'))
        self.assertFalse(db.verify_password(user[3], 'pw'))   # kata laluan lama tidak sah lagi

    def test_password_stored_as_hash(self):
        """Kata laluan tidak disimpan sebagai teks biasa."""
        db.insert_user('ali', 'ali@test.my', 'rahsia123', 'Ali', 20)
        stored = db.get_user('ali')[3]
        self.assertNotEqual(stored, 'rahsia123')
        self.assertNotIn('rahsia123', stored)
        self.assertTrue(db.is_password_hashed(stored))
        self.assertTrue(db.verify_password(stored, 'rahsia123'))
        self.assertFalse(db.verify_password(stored, 'salah'))

    def test_same_password_different_hash(self):
        """Salt rawak: kata laluan sama menghasilkan hash berbeza."""
        db.insert_user('ali', 'ali@test.my', 'sama', 'Ali', 20)
        db.insert_user('siti', 'siti@test.my', 'sama', 'Siti', 21)
        self.assertNotEqual(db.get_user('ali')[3], db.get_user('siti')[3])

    def test_legacy_plaintext_passwords_migrated(self):
        """Kata laluan teks biasa dari database lama ditukar kepada hash oleh create_db()."""
        import sqlite3
        conn = sqlite3.connect(db.DATABASE)
        conn.execute("INSERT INTO users (username, email, password, name, age) VALUES "
                     "('lama', 'lama@test.my', 'plain123', 'Lama', 30)")
        conn.commit()
        conn.close()
        self.assertFalse(db.verify_password('plain123', 'plain123'))   # teks biasa tidak diterima
        db.create_db()
        stored = db.get_user('lama')[3]
        self.assertTrue(db.is_password_hashed(stored))
        self.assertTrue(db.verify_password(stored, 'plain123'))   # pengguna masih guna kata laluan sama
        db.create_db()   # dijalankan semula: hash tidak di-hash dua kali
        self.assertEqual(db.get_user('lama')[3], stored)

    def test_blacklist_no_duplicates(self):
        db.add_to_blacklist('evil.com')
        db.add_to_blacklist('evil.com')
        self.assertEqual(len(db.get_blacklist()), 1)

    def test_keyword_saved_lowercase(self):
        db.add_keyword('LOGIN-Verify')
        self.assertEqual(db.get_keywords()[0][1], 'login-verify')

    def test_activity_counts(self):
        db.log_activity('ali', 'a.com', 'legit', False, 'ML')
        db.log_activity('ali', 'b.com', 'phishing', True, 'ML')
        db.log_activity('siti', 'c.com', 'phishing', True, 'Blacklist')
        self.assertEqual(db.get_url_counts(), (2, 1))
        self.assertEqual(db.get_url_counts_each_user('ali'), (1, 1))
        self.assertEqual(db.get_url_total_counts_each_user('siti'), 1)

    def test_feedback(self):
        db.add_feedback('ali', 'Sistem bagus', 'Suggestion')
        self.assertEqual(db.get_comment_counts(), 1)
        self.assertEqual(db.get_latest_comments()[0][1], 'Sistem bagus')

    def test_contact_info_defaults_and_update(self):
        values = {c['key']: c['value'] for c in db.get_contact_info()}
        self.assertEqual(values['email'], 'phishinguard@gmail.com')
        db.update_contact_info({'email': 'baru@test.my', 'hacker_field': 'x'})
        values = {c['key']: c['value'] for c in db.get_contact_info()}
        self.assertEqual(values['email'], 'baru@test.my')
        self.assertNotIn('hacker_field', values)


# ======================================================================
# 5. Daftar, log masuk, log keluar
# ======================================================================
class TestAuthentication(AppTestCase):

    def test_signup_creates_user(self):
        r = self.client.post('/signup', data={'username': 'baru', 'email': 'baru@test.my',
                                              'password': 'pw', 'name': 'Pengguna Baru', 'age': '21'})
        self.assertIn(b'Account successfully created', r.data)
        self.assertIsNotNone(db.get_user('baru'))

    def test_signup_duplicate_username(self):
        r = self.client.post('/signup', data={'username': 'ali', 'email': 'lain@test.my',
                                              'password': 'pw', 'name': 'Ali 2', 'age': '21'})
        self.assertIn(b'User already exists!', r.data)

    def test_login_success(self):
        r = self.client.post('/login', data={'username': 'ali', 'password': 'alipass'})
        self.assertEqual(r.status_code, 302)
        self.assertIn('/index', r.location)
        with self.client.session_transaction() as s:
            self.assertEqual(s['username'], 'ali')
            self.assertEqual(s['role'], 'user')

    def test_login_wrong_password(self):
        r = self.client.post('/login', data={'username': 'ali', 'password': 'salah'})
        self.assertIn(b'Invalid username or password!', r.data)

    def test_signup_password_hashed(self):
        self.client.post('/signup', data={'username': 'baru', 'email': 'baru@test.my',
                                          'password': 'Rahsia!9', 'name': 'Baru', 'age': '22'})
        stored = db.get_user('baru')[3]
        self.assertNotEqual(stored, 'Rahsia!9')
        self.assertTrue(db.is_password_hashed(stored))

    def test_login_with_hash_value_rejected(self):
        """Hash yang bocor dari database tidak boleh digunakan sebagai kata laluan."""
        stolen_hash = db.get_user('ali')[3]
        r = self.client.post('/login', data={'username': 'ali', 'password': stolen_hash})
        self.assertIn(b'Invalid username or password!', r.data)

    def test_secret_key_not_hardcoded(self):
        source = open(app_module.__file__, encoding='utf-8').read()
        self.assertNotIn('fgxfhcgjvhkbl8674566ohihi987r6754', source)
        self.assertGreaterEqual(len(app_module.app.secret_key), 32)

    def test_secret_key_from_environment(self):
        with mock.patch.dict(os.environ, {'PHISHINGUARD_SECRET_KEY': 'kunci-dari-env'}):
            self.assertEqual(app_module.load_secret_key(), 'kunci-dari-env')

    def test_logout(self):
        self.login_as('ali')
        r = self.client.post('/logout')
        self.assertEqual(r.status_code, 302)
        with self.client.session_transaction() as s:
            self.assertNotIn('username', s)

    def test_index_requires_login(self):
        r = self.client.get('/index')
        self.assertEqual(r.status_code, 302)
        self.assertIn('/landing', r.location)

    def test_public_pages(self):
        for path in ('/', '/landing', '/login', '/contact', '/feedback', '/publishfeedback'):
            self.assertEqual(self.client.get(path).status_code, 200, path)


# ======================================================================
# 6. Kawalan akses: pengguna biasa tidak boleh guna fungsi admin
# ======================================================================
class TestAccessControl(AppTestCase):

    ADMIN_GET = ['/admin_panel', '/admin/blacklist', '/admin/keywords',
                 '/admin/export_users', '/admin/export_activity', '/admin/export_feedback',
                 '/admin/export_blacklist', '/admin/export_users_pdf', '/admin/export_activity_pdf',
                 '/admin/export_feedback_pdf', '/admin/export_blacklist_pdf']

    def test_user_cannot_open_admin_pages(self):
        self.login_as('ali')
        for path in self.ADMIN_GET:
            r = self.client.get(path)
            self.assertEqual(r.status_code, 302, path)
            self.assertIn('/index', r.location, path)

    def test_guest_cannot_open_admin_pages(self):
        for path in self.ADMIN_GET:
            self.assertEqual(self.client.get(path).status_code, 302, path)

    def test_user_cannot_change_roles(self):
        self.login_as('ali')
        self.client.post('/admin/update_role', data={'username': 'ali', 'role': 'admin'})
        self.assertEqual(db.get_user('ali')[6], 'user')

    def test_user_cannot_delete_users(self):
        self.login_as('ali')
        self.client.post('/admin/delete_user/siti')
        self.assertIsNotNone(db.get_user('siti'))

    def test_user_cannot_reset_passwords(self):
        self.login_as('ali')
        self.client.post('/admin/reset_password', data={'username': 'siti', 'new_password': 'hack'})
        self.assertTrue(db.verify_password(db.get_user('siti')[3], 'sitipass'))

    def test_user_cannot_update_contact(self):
        self.login_as('ali')
        self.client.post('/admin/update_contact', data={'email': 'hack@evil.com'})
        values = {c['key']: c['value'] for c in db.get_contact_info()}
        self.assertEqual(values['email'], 'phishinguard@gmail.com')

    def test_user_cannot_edit_blacklist(self):
        self.login_as('ali')
        self.client.post('/admin/add_blacklist', data={'url': 'x.com'})
        self.assertEqual(db.get_blacklist(), [])


# ======================================================================
# 7. Fungsi admin
# ======================================================================
class TestAdminFunctions(AppTestCase):

    def setUp(self):
        super().setUp()
        self.login_as('admin')

    def test_admin_panel_loads(self):
        r = self.client.get('/admin_panel')
        self.assertEqual(r.status_code, 200)
        self.assertIn(b'User Management', r.data)
        self.assertIn(b'role-select', r.data)

    def test_change_role(self):
        self.client.post('/admin/update_role', data={'username': 'ali', 'role': 'admin'})
        self.assertEqual(db.get_user('ali')[6], 'admin')
        self.client.post('/admin/update_role', data={'username': 'ali', 'role': 'user'})
        self.assertEqual(db.get_user('ali')[6], 'user')

    def test_invalid_role_rejected(self):
        self.client.post('/admin/update_role', data={'username': 'ali', 'role': 'superuser'})
        self.assertEqual(db.get_user('ali')[6], 'user')

    def test_admin_cannot_demote_self_or_main_admin(self):
        db.update_user_role('siti', 'admin')
        db.update_user_role('admin', 'admin')
        siti = self.new_client('siti')
        siti.post('/admin/update_role', data={'username': 'siti', 'role': 'user'})
        siti.post('/admin/update_role', data={'username': 'admin', 'role': 'user'})
        self.assertEqual(db.get_user('siti')[6], 'admin')
        self.assertEqual(db.get_user('admin')[6], 'admin')

    def test_promoted_user_gets_admin_access_immediately(self):
        ali = self.new_client('ali')
        self.assertEqual(ali.get('/admin_panel').status_code, 302)
        self.client.post('/admin/update_role', data={'username': 'ali', 'role': 'admin'})
        self.assertEqual(ali.get('/admin_panel').status_code, 200)

    def test_delete_user_removes_their_data(self):
        db.log_activity('ali', 'a.com', 'legit', False, 'ML')
        db.add_feedback('ali', 'komen', 'General')
        self.client.post('/admin/delete_user/ali')
        self.assertIsNone(db.get_user('ali'))
        self.assertEqual(db.get_url_total_counts_each_user('ali'), 0)
        self.assertEqual(db.get_comment_counts(), 0)

    def test_cannot_delete_main_admin(self):
        db.update_user_role('siti', 'admin')
        self.new_client('siti').post('/admin/delete_user/admin')
        self.assertIsNotNone(db.get_user('admin'))

    def test_reset_password(self):
        self.client.post('/admin/reset_password', data={'username': 'ali', 'new_password': 'baru123'})
        r = self.new_client().post('/login', data={'username': 'ali', 'password': 'baru123'})
        self.assertEqual(r.status_code, 302)

    def test_blacklist_add_and_remove(self):
        self.client.post('/admin/add_blacklist', data={'url': 'evil.com/login'})
        rows = db.get_blacklist()
        self.assertEqual(rows[0][1], 'evil.com/login')
        self.client.post('/admin/remove_blacklist', data={'id': rows[0][0]})
        self.assertEqual(db.get_blacklist(), [])

    def test_keyword_add_and_remove(self):
        self.client.post('/admin/add_keyword', data={'keyword': 'Verify-Bank'})
        rows = db.get_keywords()
        self.assertEqual(rows[0][1], 'verify-bank')
        self.client.post('/admin/remove_keyword', data={'id': rows[0][0]})
        self.assertEqual(db.get_keywords(), [])

    def test_keywords_tab_in_admin_panel(self):
        """Tab Keywords dipaparkan dalam Admin Panel beserta borang dan senarai kata kunci."""
        r = self.client.get('/admin_panel')
        self.assertIn(b"switchTab('keywords'", r.data)        # butang tab
        self.assertIn(b'id="tab-keywords"', r.data)            # panel tab
        self.assertIn(b'action="/admin/add_keyword"', r.data)
        self.assertIn(b'No keywords added yet', r.data)        # senarai masih kosong
        db.add_keyword('Paypal-Login')
        r = self.client.get('/admin_panel')
        self.assertIn(b'paypal-login', r.data)                 # dipaparkan dalam huruf kecil
        self.assertIn(b'action="/admin/remove_keyword"', r.data)
        self.assertNotIn(b'No keywords added yet', r.data)

    def test_keyword_actions_return_to_keywords_tab(self):
        """Selepas tambah/buang kata kunci, admin kembali ke tab Keywords."""
        r = self.client.post('/admin/add_keyword', data={'keyword': 'bank-verify'})
        self.assertEqual(r.status_code, 302)
        self.assertIn('/admin_panel?tab=keywords', r.location)
        r = self.client.post('/admin/remove_keyword', data={'id': db.get_keywords()[0][0]})
        self.assertIn('/admin_panel?tab=keywords', r.location)

    def test_delete_feedback(self):
        db.add_feedback('ali', 'spam', 'General')
        conn = db.get_db_connection()
        fid = conn.execute('SELECT id FROM feedback').fetchone()[0]
        conn.close()
        self.client.post(f'/admin/delete_feedback/{fid}')
        self.assertEqual(db.get_comment_counts(), 0)

    def test_update_contact(self):
        r = self.client.post('/admin/update_contact', data={'phone': '+60 3-1234 5678', 'email': ''})
        self.assertIn('saved=1', r.location)
        values = {c['key']: c['value'] for c in db.get_contact_info()}
        self.assertEqual(values['phone'], '+60 3-1234 5678')
        self.assertEqual(values['email'], 'phishinguard@gmail.com')   # medan kosong diabaikan
        self.assertIn(b'+60 3-1234 5678', self.client.get('/contact').data)


# ======================================================================
# 8. Fungsi pengguna
# ======================================================================
class TestUserFeatures(AppTestCase):

    def test_scan_phishing_url(self):
        """Imbas URL phishing: disekat, dimasukkan ke blacklist, dan direkod dalam Activity."""
        self.login_as('ali')
        with mock.patch.object(scanner, 'FeatureExtraction', fake_feature_extractor(PHISHING_ROW)):
            r = self.client.post('/error', data={'url': 'https://phish-test.com'})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(db.get_url_counts_each_user('ali'), (1, 0))
        self.assertIn('https://phish-test.com', [row[1] for row in db.get_blacklist()])

    def test_scan_legit_url(self):
        self.login_as('ali')
        with mock.patch.object(scanner, 'FeatureExtraction', fake_feature_extractor(LEGIT_ROW)):
            r = self.client.post('/error', data={'url': 'www.example.com'})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(db.get_url_counts_each_user('ali'), (0, 1))
        self.assertEqual(db.get_blacklist(), [])

    def test_unverified_scan_not_blacklisted(self):
        """Laman tidak dapat dihubungi tidak dimasukkan ke blacklist."""
        self.login_as('ali')
        result = (False, 'Website could not be reached', 'Unverified', None)
        with mock.patch.object(scanner, 'scan_url_detailed', return_value=result):
            r = self.client.post('/error', data={'url': 'slow-site.com'})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(db.get_blacklist(), [])
        self.assertEqual(db.get_url_counts_each_user('ali'), (0, 0))

    def test_keyword_match_not_auto_blacklisted(self):
        self.login_as('ali')
        db.add_keyword('verify-account')
        self.client.post('/error', data={'url': 'https://example.com/verify-account'})
        self.assertEqual(db.get_blacklist(), [])

    def test_guest_scan_logged_as_guest(self):
        with mock.patch.object(scanner, 'FeatureExtraction', fake_feature_extractor(LEGIT_ROW)):
            self.client.post('/error', data={'url': 'www.example.com'})
        self.assertEqual(db.get_url_total_counts_each_user('Guest'), 1)

    def test_publish_feedback(self):
        self.login_as('ali')
        r = self.client.post('/publishfeedback', data={'feedback': 'Sangat membantu', 'feedback_type': 'Praise'})
        self.assertIn(b'Thank you for your feedback!', r.data)
        self.assertIn(b'Sangat membantu', self.client.get('/feedback').data)

    def test_search_user_sees_only_own_records(self):
        db.log_activity('ali', 'https://ali-site.com', 'legit', False, 'ML')
        db.log_activity('siti', 'https://siti-site.com', 'legit', False, 'ML')
        self.login_as('ali')
        r = self.client.get('/search?q=site')
        self.assertIn(b'ali-site.com', r.data)
        self.assertNotIn(b'siti-site.com', r.data)

    def test_search_admin_sees_all(self):
        db.log_activity('ali', 'https://ali-site.com', 'legit', False, 'ML')
        db.log_activity('siti', 'https://siti-site.com', 'legit', False, 'ML')
        self.login_as('admin')
        r = self.client.get('/search?q=site')
        self.assertIn(b'ali-site.com', r.data)
        self.assertIn(b'siti-site.com', r.data)

    def test_dashboard_and_profile(self):
        db.log_activity('ali', 'a.com', 'phishing', True, 'ML')
        self.login_as('ali')
        self.assertEqual(self.client.get('/dashboard').status_code, 200)
        r = self.client.get('/profile')
        self.assertEqual(r.status_code, 200)
        self.assertIn(b'ali@test.my', r.data)

    def test_profile_requires_login(self):
        self.assertEqual(self.client.get('/profile').status_code, 302)


# ======================================================================
# Tukar kata laluan (selepas admin reset / dari profil)
# ======================================================================
class TestChangePassword(AppTestCase):

    def test_reset_sets_must_change_flag(self):
        self.assertFalse(db.must_change_password('ali'))
        db.reset_user_password('ali', 'sementara1')
        self.assertTrue(db.must_change_password('ali'))

    def test_login_after_reset_redirects_to_change_password(self):
        db.reset_user_password('ali', 'sementara1')
        r = self.client.post('/login', data={'username': 'ali', 'password': 'sementara1'})
        self.assertEqual(r.status_code, 302)
        self.assertIn('/change_password', r.location)

    def test_other_pages_blocked_until_changed(self):
        db.reset_user_password('ali', 'sementara1')
        self.login_as('ali')
        for path in ('/index', '/profile', '/dashboard'):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 302, path)
            self.assertIn('/change_password', r.location)
        self.assertEqual(self.client.get('/change_password').status_code, 200)

    def test_forced_change_success(self):
        db.reset_user_password('ali', 'sementara1')
        self.login_as('ali')
        r = self.client.post('/change_password', data={'current_password': 'sementara1',
                                                       'new_password': 'baharu123',
                                                       'confirm_password': 'baharu123'})
        self.assertEqual(r.status_code, 302)
        self.assertFalse(db.must_change_password('ali'))
        self.assertTrue(db.verify_password(db.get_user('ali')[3], 'baharu123'))
        self.assertEqual(self.client.get('/index').status_code, 200)

    def test_wrong_current_password(self):
        self.login_as('ali')
        r = self.client.post('/change_password', data={'current_password': 'salah',
                                                       'new_password': 'baharu123',
                                                       'confirm_password': 'baharu123'})
        self.assertIn(b'Current password is incorrect.', r.data)
        self.assertTrue(db.verify_password(db.get_user('ali')[3], 'alipass'))

    def test_confirmation_mismatch(self):
        self.login_as('ali')
        r = self.client.post('/change_password', data={'current_password': 'alipass',
                                                       'new_password': 'baharu123',
                                                       'confirm_password': 'lain1234'})
        self.assertIn(b'do not match', r.data)

    def test_too_short_and_same_password_rejected(self):
        self.login_as('ali')
        r = self.client.post('/change_password', data={'current_password': 'alipass',
                                                       'new_password': 'abc', 'confirm_password': 'abc'})
        self.assertIn(b'at least 6 characters', r.data)
        r = self.client.post('/change_password', data={'current_password': 'alipass',
                                                       'new_password': 'alipass', 'confirm_password': 'alipass'})
        self.assertIn(b'must be different', r.data)

    def test_change_password_requires_login(self):
        r = self.client.get('/change_password')
        self.assertEqual(r.status_code, 302)
        self.assertIn('/login', r.location)

    def test_profile_has_change_password_button(self):
        self.login_as('ali')
        self.assertIn(b'Change Password', self.client.get('/profile').data)


# ======================================================================
# 9. Export CSV dan PDF
# ======================================================================
class TestExports(AppTestCase):

    def setUp(self):
        super().setUp()
        db.log_activity('ali', 'https://a.com', 'phishing', True, 'ML')
        db.add_feedback('ali', 'komen', 'General')
        db.add_to_blacklist('evil.com')
        self.login_as('admin')

    def test_csv_exports(self):
        expected = {'users': b'Username', 'activity': b'URL', 'feedback': b'Comment', 'blacklist': b'Date Added'}
        for name, header in expected.items():
            r = self.client.get(f'/admin/export_{name}')
            self.assertEqual(r.mimetype, 'text/csv', name)
            self.assertIn(header, r.data.splitlines()[0], name)
            self.assertIn(f'{name}_report.csv', r.headers['Content-Disposition'])

    def test_users_csv_includes_role(self):
        r = self.client.get('/admin/export_users')
        self.assertIn(b'Role', r.data.splitlines()[0])

    def test_pdf_exports(self):
        for name in ('users', 'activity', 'feedback', 'blacklist'):
            r = self.client.get(f'/admin/export_{name}_pdf')
            self.assertEqual(r.status_code, 200, name)
            self.assertEqual(r.mimetype, 'application/pdf', name)
            self.assertTrue(r.data.startswith(b'%PDF'), name)
            self.assertIn(f'{name}_report.pdf', r.headers['Content-Disposition'])

    def test_pdf_with_empty_tables(self):
        reset_database()
        db.insert_user('admin', 'admin@test.my', 'pw', 'Admin', 30)
        for name in ('activity', 'feedback', 'blacklist'):
            r = self.client.get(f'/admin/export_{name}_pdf')
            self.assertTrue(r.data.startswith(b'%PDF'), name)


# ======================================================================
# 10. Notifikasi emel admin
# ======================================================================
EMAIL_ENV = {'PHISHINGUARD_SMTP_USER': 'sender@test.my', 'PHISHINGUARD_SMTP_PASSWORD': 'app-pass',
             'PHISHINGUARD_ADMIN_EMAIL': 'admin@test.my'}


class TestNotifications(AppTestCase):

    def setUp(self):
        super().setUp()
        self.env = mock.patch.dict(os.environ, EMAIL_ENV)
        self.env.start()
        self.no_file = mock.patch.object(notifier, 'CONFIG_FILE', os.path.join(_TMP_DIR, 'tiada.cfg'))
        self.no_file.start()
        self.smtp = notifier.smtplib.SMTP
        self.smtp.reset_mock()

    def tearDown(self):
        self.no_file.stop()
        self.env.stop()

    def sent_messages(self):
        server = self.smtp.return_value.__enter__.return_value
        return [c.args[0] for c in server.send_message.call_args_list]

    def test_signup_sends_plain_text_email(self):
        self.client.post('/signup', data={'username': 'azam', 'email': 'azam@test.my', 'password': 'pw',
                                          'name': 'Azam Azman', 'age': '30'})
        msgs = self.sent_messages()
        self.assertEqual(len(msgs), 1)
        msg = msgs[0]
        self.assertEqual(msg['Subject'], '[PhishinGuard] Pendaftaran Pengguna Baharu: azam')
        self.assertEqual(msg['To'], 'admin@test.my')
        self.assertEqual(msg.get_content_type(), 'text/plain')
        body = msg.get_content()
        for text in ('Nama Penuh : Azam Azman', 'Username   : azam', 'Emel       : azam@test.my',
                     'Umur       : 30', 'Masa Daftar:', 'Sistem Notifikasi PhishinGuard'):
            self.assertIn(text, body)

    def test_duplicate_signup_sends_nothing(self):
        self.client.post('/signup', data={'username': 'ali', 'email': 'x@test.my', 'password': 'pw',
                                          'name': 'X', 'age': '20'})
        self.assertEqual(self.sent_messages(), [])

    def scan_with(self, unsafe_percentage, blocked=True, match_type='ML'):
        label = f'Website is {unsafe_percentage}.00% unsafe to use...' if unsafe_percentage else 'BLACKLISTED'
        result = (blocked, label, match_type, unsafe_percentage)
        self.login_as('ali')
        with mock.patch.object(scanner, 'scan_url_detailed', return_value=result):
            self.client.post('/error', data={'url': 'phish-test.com'})
        return self.sent_messages()

    def test_100_percent_phishing_notifies_admin(self):
        msgs = self.scan_with(100)
        self.assertEqual(len(msgs), 1)
        self.assertIn('100% Phishing', msgs[0]['Subject'])
        body = msgs[0].get_content()
        self.assertIn('Pengguna   : ali', body)
        self.assertIn('URL        : https://phish-test.com', body)

    def test_below_100_percent_does_not_notify(self):
        self.assertEqual(self.scan_with(99), [])

    def test_blacklist_match_does_not_notify(self):
        self.assertEqual(self.scan_with(None, match_type='Blacklist'), [])

    def test_ml_percentage_matches_label(self):
        # scan_url_detailed memulangkan peratus phishing yang sama dengan label
        with mock.patch.object(scanner, 'FeatureExtraction', fake_feature_extractor(PHISHING_ROW)):
            blocked, label, match, pct = scanner.scan_url_detailed('https://some-phish.com')
        self.assertTrue(blocked)
        self.assertIn(f'{pct}.00% unsafe', label)

    def test_missing_config_skips_silently(self):
        with mock.patch.dict(os.environ, {'PHISHINGUARD_SMTP_PASSWORD': ''}):
            self.assertFalse(notifier.notify_new_user('A', 'a', 'a@test.my', 20))
        self.assertEqual(self.sent_messages(), [])

    def test_smtp_failure_does_not_break_signup(self):
        self.smtp.side_effect = OSError('tiada internet')
        try:
            r = self.client.post('/signup', data={'username': 'baru', 'email': 'baru@test.my',
                                                  'password': 'pw', 'name': 'Baru', 'age': '20'})
        finally:
            self.smtp.side_effect = None
        self.assertIn(b'Account successfully created', r.data)
        self.assertIsNotNone(db.get_user('baru'))


# ======================================================================
# 11. (Pilihan) Ujian dalam talian - imbas laman sebenar
# ======================================================================
@unittest.skipUnless(os.environ.get('PHISHINGUARD_ONLINE') == '1',
                     'Ujian dalam talian dilangkau (tetapkan PHISHINGUARD_ONLINE=1 untuk jalankan)')
class TestOnline(unittest.TestCase):

    def setUp(self):
        reset_database()

    def test_known_legit_sites_are_safe(self):
        for url in ('https://www.wikipedia.org', 'www.ppj.gov.my'):
            blocked, label, match = scanner.scan_url(url)
            print(f'\n      {url}: {label}')
            self.assertFalse(blocked, url)

    def test_feature_extraction_real_site(self):
        values = feature.FeatureExtraction('https://www.wikipedia.org').getFeaturesList()
        self.assertEqual(len(values), 30)
        self.assertEqual(values[IDX['HTTPS']], 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
