import sqlite3
import datetime
import os
from werkzeug.security import generate_password_hash, check_password_hash

DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'database.db')

def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def create_db():
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    
    # Create users table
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

    # Create feedback table
    c.execute('''CREATE TABLE IF NOT EXISTS feedback 
                 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT,
                    name TEXT,
                    timestamp DATETIME NOT NULL,
                    comment TEXT NOT NULL,
                    type TEXT DEFAULT 'General'
                 )''')
    
    # Create activity table for URL scanning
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

    # Create Blacklist table
    c.execute('''CREATE TABLE IF NOT EXISTS Blacklist
                 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT UNIQUE NOT NULL,
                    addedDate DATETIME NOT NULL
                 )''')

    # Create Keywords table
    c.execute('''CREATE TABLE IF NOT EXISTS Keywords
                 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    word TEXT UNIQUE NOT NULL,
                    addedDate DATETIME NOT NULL
                 )''')

    # Ensure users table has 'role' column
    c.execute("PRAGMA table_info(users)")
    user_columns = [row[1] for row in c.fetchall()]
    if user_columns and 'role' not in user_columns:
        c.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'")
    # Tanda 1 = pengguna wajib tukar kata laluan selepas admin reset
    if user_columns and 'must_change_password' not in user_columns:
        c.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER DEFAULT 0")

    # Ensure feedback table has 'type' column
    c.execute("PRAGMA table_info(feedback)")
    feedback_columns = [row[1] for row in c.fetchall()]
    if feedback_columns and 'type' not in feedback_columns:
        c.execute("ALTER TABLE feedback ADD COLUMN type TEXT DEFAULT 'General'")

    # Ensure Activity table has 'matchType' column
    c.execute("PRAGMA table_info(Activity)")
    activity_columns = [row[1] for row in c.fetchall()]
    if activity_columns and 'matchType' not in activity_columns:
        c.execute("ALTER TABLE Activity ADD COLUMN matchType TEXT DEFAULT 'ML'")

    # Tukar kata laluan lama (teks biasa) kepada hash - pengguna masih guna kata laluan yang sama
    c.execute("SELECT id, password FROM users")
    for user_id, stored in c.fetchall():
        if not is_password_hashed(stored):
            c.execute("UPDATE users SET password=? WHERE id=?", (hash_password(stored), user_id))

    conn.commit()
    conn.close()

# --- Keselamatan kata laluan ---
# Kata laluan TIDAK disimpan sebagai teks biasa. werkzeug menjana hash scrypt dengan salt rawak,
# jadi dua pengguna dengan kata laluan sama tetap mendapat hash berbeza.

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

def add_to_blacklist(url):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    try:
        c.execute("INSERT INTO Blacklist (url, addedDate) VALUES (?, ?)", (url, datetime.datetime.now()))
        conn.commit()
    except sqlite3.IntegrityError:
        pass
    conn.close()

def add_keyword(word):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    try:
        c.execute("INSERT INTO Keywords (word, addedDate) VALUES (?, ?)", (word.lower(), datetime.datetime.now()))
        conn.commit()
    except sqlite3.IntegrityError:
        pass
    conn.close()

def get_blacklist():
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("SELECT * FROM Blacklist ORDER BY addedDate DESC")
    rows = c.fetchall()
    conn.close()
    return rows

def get_keywords():
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("SELECT * FROM Keywords ORDER BY addedDate DESC")
    rows = c.fetchall()
    conn.close()
    return rows

def reset_user_password(username, new_password):
    """Admin tetapkan kata laluan sementara. Pengguna WAJIB menukarnya selepas log masuk."""
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("UPDATE users SET password=?, must_change_password=1 WHERE username=?",
              (hash_password(new_password), username))
    conn.commit()
    conn.close()

def change_user_password(username, new_password):
    """Pengguna tukar kata laluan sendiri. Tanda 'wajib tukar' dibuang."""
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("UPDATE users SET password=?, must_change_password=0 WHERE username=?",
              (hash_password(new_password), username))
    conn.commit()
    conn.close()

def must_change_password(username):
    """Pulangkan True jika pengguna perlu tukar kata laluan (selepas admin reset)."""
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("SELECT must_change_password FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()
    return bool(row and row[0])

# --- Contact Us info (boleh dikemas kini oleh admin) ---
# Susunan kekal: (key, label, ikon FontAwesome, nilai lalai)
CONTACT_FIELDS = [
    ('company',   'Company Name',   'far fa-building',  'Phishinguard'),
    ('email',     'Email Address',  'far fa-envelope',  'phishinguard@gmail.com'),
    ('phone',     'Contact Number', 'fas fa-phone',     '+012 9279442'),
    ('facebook',  'Facebook',       'fab fa-facebook',  '@phishinguard'),
    ('instagram', 'Instagram',      'fab fa-instagram', '@phishinguard'),
]

def _ensure_contact_table(c):
    c.execute('''CREATE TABLE IF NOT EXISTS ContactInfo
                 (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                 )''')

def get_contact_info():
    """Pulangkan senarai dict {key, label, icon, value} untuk halaman Contact Us."""
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    _ensure_contact_table(c)
    c.execute("SELECT key, value FROM ContactInfo")
    saved = dict(c.fetchall())
    conn.commit()
    conn.close()
    return [{'key': k, 'label': label, 'icon': icon, 'value': saved.get(k, default)}
            for k, label, icon, default in CONTACT_FIELDS]

def update_contact_info(values):
    """Simpan maklumat contact. `values` ialah dict {key: value}; hanya key yang sah disimpan."""
    valid_keys = {f[0] for f in CONTACT_FIELDS}
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    _ensure_contact_table(c)
    for k, v in values.items():
        if k in valid_keys:
            c.execute("INSERT OR REPLACE INTO ContactInfo (key, value) VALUES (?, ?)", (k, v.strip()))
    conn.commit()
    conn.close()

def update_user_role(username, role):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("UPDATE users SET role=? WHERE username=?", (role, username))
    conn.commit()
    conn.close()

def insert_user(username, email, password, name, age):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    sql_query = "INSERT INTO users (username, email, password, name, age) VALUES (?, ?, ?, ?, ?)"
    c.execute(sql_query, (username, email, hash_password(password), name, age))
    conn.commit()
    conn.close()

def get_user(username):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE username=?", (username,))
    user = c.fetchone()
    conn.close()
    return user

def get_latest_comments():
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("SELECT name, comment, SUBSTR(timestamp, 1, 19), type FROM feedback ORDER BY timestamp DESC")
    rows = c.fetchall()
    conn.close()
    return rows

def get_user_profile(username):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("SELECT name, age, email, username FROM users where username=?", (username,))
    rows = c.fetchall()
    conn.close()
    return rows

def get_url_counts_each_user(username):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM Activity WHERE urlType = 'phishing' and username=?", (username,))
    phishing_count = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM Activity WHERE urlType = 'legit' and username=?", (username,))
    legit_count = cursor.fetchone()[0]
    conn.close()
    return phishing_count, legit_count

def get_url_total_counts_each_user(username):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM Activity where username=?", (username,))
    total_count = cursor.fetchone()[0]
    conn.close()
    return total_count

def get_url_counts():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM Activity WHERE urlType = 'phishing'")
    phishing_count = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM Activity WHERE urlType = 'legit'")
    legit_count = cursor.fetchone()[0]
    conn.close()
    return phishing_count, legit_count

def get_comment_counts():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM feedback")
    comment_count = cursor.fetchone()[0]
    conn.close()
    return comment_count

def get_latest_urls():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT username, url, urlDate, urlType, blockedFlag FROM Activity ORDER BY urlDate DESC LIMIT 7")
    latest_urls = cursor.fetchall()
    conn.close()
    return latest_urls

def log_activity(username, url, url_type, blocked, match_type):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    sql = "INSERT INTO Activity (username, url, urlDate, urlType, blockedFlag, matchType) VALUES (?, ?, ?, ?, ?, ?)"
    cursor.execute(sql, (username, url, datetime.datetime.now(), url_type, blocked, match_type))
    conn.commit()
    conn.close()

def add_feedback(username, feedback, feedback_type):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute('INSERT INTO feedback (username, name, timestamp, comment, type) VALUES (?, ?, ?, ?, ?)',
                   (username, username, datetime.datetime.now(), feedback, feedback_type))
    conn.commit()
    conn.close()
