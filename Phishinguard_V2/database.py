import sqlite3
import datetime
import os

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
                    role TEXT DEFAULT 'user'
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

    conn.commit()
    conn.close()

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
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("UPDATE users SET password=? WHERE username=?", (new_password, username))
    conn.commit()
    conn.close()

def insert_user(username, email, password, name, age):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    sql_query = "INSERT INTO users (username, email, password, name, age) VALUES (?, ?, ?, ?, ?)"
    c.execute(sql_query, (username, email, password, name, age))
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
