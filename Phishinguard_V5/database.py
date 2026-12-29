"""Lapisan akses data (DAL) PhishinGuard - SEMUA SQL aplikasi berada dalam fail ini.

Dwi-backend:
- PostgreSQL (Supabase) jika DATABASE_URL bermula dengan postgres:// atau postgresql://.
  Sambungan melalui psycopg_pool dengan prepare_threshold=None (WAJIB untuk Supabase
  Transaction Pooler / PgBouncer port 6543).
- SQLite (fail database.db) jika DATABASE_URL tiada - untuk pembangunan lokal dan unit test.

SQL ditulis sekali menggunakan placeholder '?'; _q() menukarnya kepada '%s' untuk
PostgreSQL. Semua nilai dihantar sebagai parameter (bukan disambung ke string SQL),
jadi kebal terhadap SQL Injection.

Masa disimpan dalam UTC. Paparan ditukar ke zon masa aplikasi (APP_TIMEZONE, lalai
Asia/Kuala_Lumpur) oleh penapis Jinja `fmt_dt` dalam app.py.
"""
import datetime
import os
import re
import sqlite3
import threading
from contextlib import contextmanager

from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, 'database.db')
MIGRATION_FILE = os.path.join(BASE_DIR, 'migrations', '001_init.sql')

_pg_pool = None
_pg_pool_lock = threading.Lock()


# ----------------------------------------------------------------------
# Sambungan
# ----------------------------------------------------------------------
def _database_url():
    return os.environ.get('DATABASE_URL', '').strip()


def is_postgres():
    """True jika aplikasi menggunakan PostgreSQL (Supabase)."""
    return _database_url().startswith(('postgres://', 'postgresql://'))


def _get_pg_pool():
    """Pool sambungan PostgreSQL (dicipta sekali bagi setiap proses worker)."""
    global _pg_pool
    if _pg_pool is None:
        with _pg_pool_lock:
            if _pg_pool is None:
                from psycopg_pool import ConnectionPool
                _pg_pool = ConnectionPool(
                    conninfo=_database_url(),
                    min_size=1,
                    max_size=int(os.environ.get('DB_POOL_MAX_SIZE', '5')),
                    # WAJIB untuk Supabase PgBouncer (transaction mode): tiada prepared statements
                    kwargs={"prepare_threshold": None},
                    timeout=15,
                    open=True,
                )
    return _pg_pool


@contextmanager
def get_conn():
    """Context manager sambungan: commit() jika berjaya, rollback() jika berlaku ralat."""
    if is_postgres():
        with _get_pg_pool().connection() as conn:
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
    else:
        conn = sqlite3.connect(DATABASE)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def get_db_connection():
    """Sambungan SQLite mentah (untuk ujian/penyelenggaraan lokal sahaja).
    Kod aplikasi WAJIB guna fungsi DAL di bawah, bukan fungsi ini."""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def _q(sql):
    """Tukar placeholder '?' kepada '%s' bagi PostgreSQL (psycopg)."""
    return sql.replace('?', '%s') if is_postgres() else sql


def _run(sql, params=(), fetch=None):
    """Laksanakan satu pernyataan. fetch: None (pulang rowcount), 'one' atau 'all'."""
    with get_conn() as conn:
        cur = conn.cursor()
        cur.execute(_q(sql), tuple(params))
        if fetch == 'one':
            return cur.fetchone()
        if fetch == 'all':
            return cur.fetchall()
        return cur.rowcount


def _now():
    """Masa semasa dalam UTC. PostgreSQL: datetime ber-zon. SQLite: teks ISO (UTC)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    if is_postgres():
        return now
    return now.replace(tzinfo=None).strftime('%Y-%m-%d %H:%M:%S.%f')


def ping():
    """Semakan kesihatan pangkalan data (endpoint /health)."""
    try:
        row = _run("SELECT 1", fetch='one')
        return bool(row and row[0] == 1)
    except Exception as e:
        print(f"[DB] ping gagal: {e}")
        return False


# ----------------------------------------------------------------------
# Skema
# ----------------------------------------------------------------------
def _migration_statements():
    with open(MIGRATION_FILE, encoding='utf-8') as f:
        lines = [line for line in f if not line.strip().startswith('--')]
    return [s.strip() for s in ''.join(lines).split(';') if s.strip()]


def _create_sqlite_schema(c):
    c.execute('''CREATE TABLE IF NOT EXISTS users
                (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL,
                    name TEXT NOT NULL,
                    age INTEGER NOT NULL,
                    role TEXT DEFAULT 'user',
                    must_change_password INTEGER DEFAULT 0
                )''')
    c.execute('''CREATE TABLE IF NOT EXISTS feedback
                 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT,
                    name TEXT,
                    timestamp DATETIME NOT NULL,
                    comment TEXT NOT NULL,
                    type TEXT DEFAULT 'General'
                 )''')
    c.execute('''CREATE TABLE IF NOT EXISTS Activity
                 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT,
                    url TEXT NOT NULL,
                    urlDate DATETIME NOT NULL,
                    urlType TEXT NOT NULL,
                    blockedFlag BOOLEAN NOT NULL,
                    matchType TEXT DEFAULT 'ML'
                 )''')
    c.execute('''CREATE TABLE IF NOT EXISTS Blacklist
                 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT UNIQUE NOT NULL,
                    addedDate DATETIME NOT NULL
                 )''')
    c.execute('''CREATE TABLE IF NOT EXISTS Keywords
                 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    word TEXT UNIQUE NOT NULL,
                    addedDate DATETIME NOT NULL
                 )''')
    c.execute('''CREATE TABLE IF NOT EXISTS ContactInfo
                 (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                 )''')

    # Naik taraf database.db lama: tambah lajur yang belum wujud
    def columns(table):
        c.execute(f"PRAGMA table_info({table})")
        return [row[1] for row in c.fetchall()]

    user_columns = columns('users')
    if 'role' not in user_columns:
        c.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'")
    if 'must_change_password' not in user_columns:
        c.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER DEFAULT 0")
    if 'type' not in columns('feedback'):
        c.execute("ALTER TABLE feedback ADD COLUMN type TEXT DEFAULT 'General'")
    if 'matchType' not in columns('Activity'):
        c.execute("ALTER TABLE Activity ADD COLUMN matchType TEXT DEFAULT 'ML'")


def create_db():
    """Cipta skema. PostgreSQL: laksanakan migrations/001_init.sql. SQLite: cipta jadual lokal."""
    with get_conn() as conn:
        c = conn.cursor()
        if is_postgres():
            for statement in _migration_statements():
                c.execute(statement)
        else:
            _create_sqlite_schema(c)

        # Tukar kata laluan lama (teks biasa) kepada hash - pengguna masih guna kata laluan yang sama
        c.execute("SELECT id, password FROM users")
        for user_id, stored in c.fetchall():
            if not is_password_hashed(stored):
                c.execute(_q("UPDATE users SET password=? WHERE id=?"), (hash_password(stored), user_id))


def bootstrap_admin():
    """Cipta akaun pentadbir awal SEKALI sahaja daripada pembolehubah persekitaran
    ADMIN_BOOTSTRAP_USERNAME / ADMIN_BOOTSTRAP_EMAIL / ADMIN_BOOTSTRAP_PASSWORD.
    Jika akaun sudah wujud (atau pembolehubah tiada), tiada apa-apa dilakukan.
    Pulangkan True jika admin baharu dicipta."""
    username = os.environ.get('ADMIN_BOOTSTRAP_USERNAME', '').strip()
    email = os.environ.get('ADMIN_BOOTSTRAP_EMAIL', '').strip()
    password = os.environ.get('ADMIN_BOOTSTRAP_PASSWORD', '')
    if not (username and email and password):
        return False
    if get_user(username):
        return False
    _run("INSERT INTO users (username, email, password, name, age, role) VALUES (?, ?, ?, ?, ?, ?) "
         "ON CONFLICT DO NOTHING",
         (username, email, hash_password(password), 'Administrator', 30, 'admin'))
    print(f"Bootstrapped initial admin user '{username}'")
    return True


# ----------------------------------------------------------------------
# Keselamatan kata laluan
# Kata laluan TIDAK disimpan sebagai teks biasa. werkzeug menjana hash scrypt dengan salt rawak.
# ----------------------------------------------------------------------
def hash_password(password):
    """Tukar kata laluan kepada hash sehala (scrypt + salt) untuk disimpan dalam database."""
    return generate_password_hash(password)


def is_password_hashed(stored):
    """Semak sama ada nilai dalam database sudah berbentuk hash (bukan teks biasa)."""
    return isinstance(stored, str) and stored.startswith(('scrypt:', 'pbkdf2:'))


def verify_password(stored, password):
    """Bandingkan kata laluan yang ditaip dengan hash dalam database."""
    if not stored or not is_password_hashed(stored):
        return False
    return check_password_hash(stored, password)


# ----------------------------------------------------------------------
# Pengguna
# ----------------------------------------------------------------------
def insert_user(username, email, password, name, age):
    _run("INSERT INTO users (username, email, password, name, age) VALUES (?, ?, ?, ?, ?)",
         (username, email, hash_password(password), name, int(age)))


def get_user(username):
    return _run("SELECT * FROM users WHERE username=?", (username,), fetch='one')


def get_user_by_email(email):
    return _run("SELECT * FROM users WHERE LOWER(email)=LOWER(?)", (email,), fetch='one')


def get_user_auth_state(username):
    """Satu query untuk before_request: pulangkan (role, must_change_password) atau None."""
    row = _run("SELECT role, must_change_password FROM users WHERE username=?", (username,), fetch='one')
    if not row:
        return None
    return (row[0] or 'user'), bool(row[1])


def get_all_users():
    return _run("SELECT * FROM users ORDER BY id", fetch='all')


def get_user_profile(username):
    return _run("SELECT name, age, email, username FROM users WHERE username=?", (username,), fetch='all')


def update_user_role(username, role):
    _run("UPDATE users SET role=? WHERE username=?", (role, username))


def reset_user_password(username, new_password):
    """Admin tetapkan kata laluan sementara. Pengguna WAJIB menukarnya selepas log masuk."""
    _run("UPDATE users SET password=?, must_change_password=? WHERE username=?",
         (hash_password(new_password), True, username))


def change_user_password(username, new_password):
    """Pengguna tukar kata laluan sendiri. Tanda 'wajib tukar' dibuang."""
    _run("UPDATE users SET password=?, must_change_password=? WHERE username=?",
         (hash_password(new_password), False, username))


def must_change_password(username):
    """Pulangkan True jika pengguna perlu tukar kata laluan (selepas admin reset)."""
    state = get_user_auth_state(username)
    return bool(state and state[1])


def delete_user_cascade(username):
    """Padam pengguna beserta semua aktiviti dan feedback miliknya (dalam satu transaksi)."""
    with get_conn() as conn:
        c = conn.cursor()
        c.execute(_q("DELETE FROM Activity WHERE username=?"), (username,))
        c.execute(_q("DELETE FROM feedback WHERE username=?"), (username,))
        c.execute(_q("DELETE FROM users WHERE username=?"), (username,))


def get_users_for_export():
    return _run("SELECT id, username, email, name, age, COALESCE(role, 'user') FROM users ORDER BY id",
                fetch='all')


def get_users_for_pdf():
    return _run("SELECT username, email, name, age, COALESCE(role, 'user') FROM users ORDER BY id",
                fetch='all')


# ----------------------------------------------------------------------
# Blacklist & Keywords
# ----------------------------------------------------------------------
def add_to_blacklist(url):
    _run("INSERT INTO Blacklist (url, addedDate) VALUES (?, ?) ON CONFLICT (url) DO NOTHING",
         (url, _now()))


def remove_blacklist(blacklist_id):
    _run("DELETE FROM Blacklist WHERE id=?", (int(blacklist_id),))


def get_blacklist():
    return _run("SELECT id, url, addedDate FROM Blacklist ORDER BY addedDate DESC", fetch='all')


def is_url_blacklisted(candidates):
    """True jika mana-mana bentuk URL (mentah / dengan skema / tanpa skema) ada dalam Blacklist."""
    candidates = [c for c in dict.fromkeys(candidates) if c]
    if not candidates:
        return False
    placeholders = ', '.join('?' for _ in candidates)
    row = _run(f"SELECT 1 FROM Blacklist WHERE url IN ({placeholders}) LIMIT 1", candidates, fetch='one')
    return row is not None


def add_keyword(word):
    _run("INSERT INTO Keywords (word, addedDate) VALUES (?, ?) ON CONFLICT (word) DO NOTHING",
         (word.lower(), _now()))


def remove_keyword(keyword_id):
    _run("DELETE FROM Keywords WHERE id=?", (int(keyword_id),))


def get_keywords():
    return _run("SELECT id, word, addedDate FROM Keywords ORDER BY addedDate DESC", fetch='all')


def get_keyword_words():
    return [row[0] for row in _run("SELECT word FROM Keywords", fetch='all')]


# ----------------------------------------------------------------------
# Contact Us (boleh dikemas kini oleh admin)
# Susunan kekal: (key, label, ikon FontAwesome, nilai lalai)
# ----------------------------------------------------------------------
CONTACT_FIELDS = [
    ('company',   'Company Name',   'far fa-building',  'Phishinguard'),
    ('email',     'Email Address',  'far fa-envelope',  'phishinguard@gmail.com'),
    ('phone',     'Contact Number', 'fas fa-phone',     '+012 9279442'),
    ('facebook',  'Facebook',       'fab fa-facebook',  '@phishinguard'),
    ('instagram', 'Instagram',      'fab fa-instagram', '@phishinguard'),
]


def get_contact_info():
    """Pulangkan senarai dict {key, label, icon, value} untuk halaman Contact Us."""
    saved = dict(_run("SELECT key, value FROM ContactInfo", fetch='all'))
    return [{'key': k, 'label': label, 'icon': icon, 'value': saved.get(k, default)}
            for k, label, icon, default in CONTACT_FIELDS]


def update_contact_info(values):
    """Simpan maklumat contact. `values` ialah dict {key: value}; hanya key yang sah disimpan."""
    valid_keys = {f[0] for f in CONTACT_FIELDS}
    with get_conn() as conn:
        c = conn.cursor()
        for k, v in values.items():
            if k in valid_keys:
                c.execute(_q("INSERT INTO ContactInfo (key, value) VALUES (?, ?) "
                             "ON CONFLICT (key) DO UPDATE SET value = excluded.value"), (k, v.strip()))


# ----------------------------------------------------------------------
# Feedback
# ----------------------------------------------------------------------
def add_feedback(username, feedback, feedback_type):
    _run('INSERT INTO feedback (username, name, "timestamp", comment, type) VALUES (?, ?, ?, ?, ?)',
         (username, username, _now(), feedback, feedback_type))


def delete_feedback(feedback_id):
    _run("DELETE FROM feedback WHERE id=?", (int(feedback_id),))


def get_latest_comments():
    return _run('SELECT name, comment, "timestamp", type FROM feedback ORDER BY "timestamp" DESC',
                fetch='all')


def get_all_feedback():
    return _run('SELECT id, username, name, "timestamp", comment, type FROM feedback '
                'ORDER BY "timestamp" DESC', fetch='all')


def get_feedback_for_pdf():
    return _run('SELECT username, COALESCE(type, \'General\'), "timestamp", comment FROM feedback '
                'ORDER BY "timestamp" DESC', fetch='all')


def get_comment_counts():
    return _run("SELECT COUNT(*) FROM feedback", fetch='one')[0]


# ----------------------------------------------------------------------
# Aktiviti imbasan URL
# ----------------------------------------------------------------------
def log_activity(username, url, url_type, blocked, match_type):
    _run("INSERT INTO Activity (username, url, urlDate, urlType, blockedFlag, matchType) "
         "VALUES (?, ?, ?, ?, ?, ?)",
         (username, url, _now(), url_type, bool(blocked), match_type))


def _count_by_type(username=None):
    sql = "SELECT urlType, COUNT(*) FROM Activity"
    params = ()
    if username is not None:
        sql += " WHERE username=?"
        params = (username,)
    counts = dict(_run(sql + " GROUP BY urlType", params, fetch='all'))
    return counts.get('phishing', 0), counts.get('legit', 0)


def get_url_counts():
    return _count_by_type()


def get_url_counts_each_user(username):
    return _count_by_type(username)


def get_url_total_counts_each_user(username):
    return _run("SELECT COUNT(*) FROM Activity WHERE username=?", (username,), fetch='one')[0]


def get_latest_urls(limit=7):
    return _run("SELECT username, url, urlDate, urlType, blockedFlag FROM Activity "
                "ORDER BY urlDate DESC LIMIT ?", (int(limit),), fetch='all')


def get_all_activity():
    return _run("SELECT username, url, urlDate, urlType FROM Activity ORDER BY urlDate DESC", fetch='all')


def get_activity_for_export():
    return _run("SELECT username, url, urlDate, urlType, blockedFlag FROM Activity ORDER BY urlDate DESC",
                fetch='all')


def search_activity(query, username=None):
    """Cari URL dalam log aktiviti (tidak sensitif huruf). Jika username diberi, hanya rekod pengguna itu."""
    pattern = '%' + re.sub(r'([\\%_])', r'\\\1', query.lower()) + '%'
    sql = ("SELECT username, url, urlDate, urlType, blockedFlag FROM Activity "
           "WHERE LOWER(url) LIKE ? ESCAPE '\\'")
    params = [pattern]
    if username is not None:
        sql += " AND username=?"
        params.append(username)
    return _run(sql + " ORDER BY urlDate DESC", params, fetch='all')
