
#importing required libraries
import numpy as np
import os
from flask import Flask, request, render_template, session, redirect, url_for
import datetime
import warnings
import database as db
import scanner

warnings.filterwarnings('ignore')

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or os.urandom(32).hex()

@app.before_request
def sync_user_role():
    """Pastikan session['role'] sentiasa dikemas kini mengikut database bagi pengguna yang sedang login."""
    username = session.get('username')
    if username:
        user = db.get_user(username)
        if user and len(user) > 6 and user[6]:
            session['role'] = user[6]
        elif username == 'admin':
            session['role'] = 'admin'
        else:
            session['role'] = 'user'

def is_admin():
    """Semak sama ada pengguna semasa mempunyai akses admin."""
    return session.get('role') == 'admin' or session.get('username') == 'admin'

# --- Routes ---

@app.route("/")
@app.route("/landing")
def landing():
    """Paparkan halaman utama (landing page)."""
    return render_template("landing.html")

@app.route("/signup", methods=["GET", "POST"])
def signup():
    """Daftar akaun pengguna baharu. Semak jika username sudah wujud sebelum simpan ke database."""
    if request.method == "POST":
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        name = request.form['name']
        age = request.form['age']
        
        if db.get_user(username):
            message = "User already exists!"
            return render_template('login.html', message=message)
        
        db.insert_user(username, email, password, name, age)
        message = "Account successfully created"
        return render_template('login.html', message=message)
    return render_template('login.html')

@app.route("/login", methods=["GET", "POST"])
def login():
    """Sahkan username dan password pengguna, kemudian simpan sesi dan redirect ke dashboard."""
    if request.method == "POST":
        username = request.form['username']
        password = request.form['password']
        user = db.get_user(username)

        if user and user[3] == password:
            session['username'] = username
            session['role'] = user[6] if len(user) > 6 and user[6] else ('admin' if username == 'admin' else 'user')
            return redirect(url_for('index'))
        return render_template('login.html', message="Invalid username or password!")
    return render_template('login.html')

@app.route('/publishfeedback', methods=["GET", "POST"])
def publishfeedback():
    """Terima dan simpan maklum balas (feedback) daripada pengguna atau tetamu."""
    if request.method == 'POST':
        feedback = request.form['feedback']
        feedback_type = request.form.get('feedback_type', 'General')
        username = session.get('username', 'Guest')
        db.add_feedback(username, feedback, feedback_type)
        return render_template('publishfeedback.html', message='Thank you for your feedback!')
    return render_template('publishfeedback.html')

@app.route('/feedback')
def feedback():
    """Paparkan senarai maklum balas terkini."""
    rows = db.get_latest_comments()
    return render_template('feedback.html', rows=rows)

@app.route('/index')
def index():
    """Halaman utama selepas login. Admin lihat statistik keseluruhan, pengguna biasa lihat statistik sendiri."""
    user = session.get('username')
    if not user:
        return redirect(url_for('landing'))
        
    if is_admin():
        phishing_count, legit_count = db.get_url_counts()
        total_count = phishing_count + legit_count
        return render_template('index_admin.html', user=user, x=total_count, y=phishing_count, z=legit_count)
    else:
        phishing_count, legit_count = db.get_url_counts_each_user(user)
        total_count = db.get_url_total_counts_each_user(user)
        return render_template("index_admin.html", user=user, x=total_count, y=phishing_count, z=legit_count)

@app.route("/logout", methods=["POST"])
def logout():
    """Padam sesi pengguna dan kembali ke halaman landing."""
    session.pop('username', None)
    session.pop('role', None)
    return redirect(url_for('landing'))

@app.route("/contact")
def contact():
    """Paparkan halaman hubungi kami (contact)."""
    return render_template("contact.html")

@app.route("/profile")
def profile():
    """Paparkan profil pengguna beserta statistik imbasan URL miliknya."""
    user = session.get('username')
    if not user:
        return redirect(url_for('login', message="Please login to view your profile"))

    rows = db.get_user_profile(user)
    phishing_count, legit_count = db.get_url_counts_each_user(user)
    total_count = db.get_url_total_counts_each_user(user)

    return render_template("profile.html", x=total_count, y=phishing_count, z=legit_count, rows=rows)

@app.route("/dashboard")
def dashboard():
    """Paparkan dashboard dengan jumlah URL phishing/legit, jumlah komen dan URL terkini."""
    phishing_count, legit_count = db.get_url_counts()
    comment_count = db.get_comment_counts()
    urls = db.get_latest_urls()
    return render_template("dashboard.html", legit_count=legit_count, phishing_count=phishing_count, comment_count=comment_count, latest_urls=urls)

@app.route("/admin_panel")
def admin_panel():
    """Panel admin: paparkan semua pengguna, feedback, log aktiviti dan blacklist (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    
    conn = db.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users")
    all_users = cursor.fetchall()
    cursor.execute("SELECT * FROM feedback ORDER BY timestamp DESC")
    all_feedback = cursor.fetchall()
    cursor.execute("SELECT username, url, urlDate, urlType FROM Activity ORDER BY urlDate DESC")
    all_logs = cursor.fetchall()
    conn.close()

    blacklist = db.get_blacklist()
    
    return render_template("admin_panel.html", all_users=all_users, all_feedback=all_feedback, all_logs=all_logs, blacklist=blacklist)

@app.route("/admin/delete_user/<username>", methods=["POST"])
def delete_user(username):
    """Padam pengguna beserta semua aktiviti dan feedback miliknya (admin sahaja, akaun admin tidak boleh dipadam)."""
    if not is_admin() or username == 'admin' or username == session.get('username'):
        return redirect(url_for('index'))
    
    conn = db.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM Activity WHERE username=?", (username,))
    cursor.execute("DELETE FROM feedback WHERE username=?", (username,))
    cursor.execute("DELETE FROM users WHERE username=?", (username,))
    conn.commit()
    conn.close()
    return redirect(url_for('admin_panel'))

@app.route("/admin/delete_feedback/<int:id>", methods=["POST"])
def delete_feedback(id):
    """Padam satu feedback berdasarkan ID (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    
    conn = db.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM feedback WHERE id=?", (id,))
    conn.commit()
    conn.close()
    return redirect(url_for('admin_panel', tab='feedback'))

@app.route("/search")
def search():
    """Cari URL dalam log aktiviti. Admin boleh cari semua rekod, pengguna biasa hanya rekod sendiri."""
    search_query = request.args.get('q', '').lower()
    results = []
    if search_query:
        user = session.get('username')
        conn = db.get_db_connection()
        cursor = conn.cursor()
        if is_admin():
            cursor.execute("SELECT username, url, urlDate, urlType, blockedFlag FROM Activity WHERE url LIKE ? ORDER BY urlDate DESC", ('%' + search_query + '%',))
        else:
            cursor.execute("SELECT username, url, urlDate, urlType, blockedFlag FROM Activity WHERE url LIKE ? AND username=? ORDER BY urlDate DESC", ('%' + search_query + '%', user))
        results = cursor.fetchall()
        conn.close()
    return render_template('search_results.html', results=results, search_query=request.args.get('q', ''))

@app.route("/admin/blacklist", methods=["GET"])
def admin_blacklist():
    """Paparkan senarai URL dalam blacklist (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    blacklist = db.get_blacklist()
    return render_template("admin_blacklist.html", blacklist=blacklist)

@app.route("/admin/add_blacklist", methods=["POST"])
def add_blacklist():
    """Tambah URL baharu ke dalam blacklist (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    url = request.form.get("url")
    if url:
        db.add_to_blacklist(url)
    return redirect(url_for('admin_panel', tab='blacklist'))

@app.route("/admin/remove_blacklist", methods=["POST"])
def remove_blacklist():
    """Buang URL daripada blacklist berdasarkan ID (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    id = request.form.get("id")
    if id:
        conn = db.get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM Blacklist WHERE id=?", (id,))
        conn.commit()
        conn.close()
    return redirect(url_for('admin_panel', tab='blacklist'))

@app.route("/admin/keywords", methods=["GET"])
def admin_keywords():
    """Paparkan senarai kata kunci (keyword) phishing (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    keywords = db.get_keywords()
    return render_template("admin_keywords.html", keywords=keywords)

@app.route("/admin/add_keyword", methods=["POST"])
def add_keyword():
    """Tambah kata kunci phishing baharu (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    word = request.form.get("keyword")
    if word:
        db.add_keyword(word)
    return redirect(url_for('admin_keywords'))

@app.route("/admin/remove_keyword", methods=["POST"])
def remove_keyword():
    """Buang kata kunci berdasarkan ID (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    id = request.form.get("id")
    if id:
        conn = db.get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM Keywords WHERE id=?", (id,))
        conn.commit()
        conn.close()
    return redirect(url_for('admin_keywords'))

@app.route("/admin/reset_password", methods=["POST"])
def admin_reset_password():
    """Tetapkan semula kata laluan pengguna (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    username = request.form.get("username")
    new_password = request.form.get("new_password")
    if username and new_password:
        db.reset_user_password(username, new_password)
    return redirect(url_for('admin_panel'))

@app.route("/admin/export_users")
def export_users():
    """Eksport senarai pengguna ke fail CSV (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    import csv
    from io import StringIO
    from flask import Response
    conn = db.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, name, age FROM users")
    users = cursor.fetchall()
    conn.close()
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'Username', 'Email', 'Name', 'Age'])
    cw.writerows(users)
    return Response(si.getvalue(), mimetype="text/csv", headers={"Content-disposition": "attachment; filename=users_report.csv"})

@app.route("/admin/export_activity")
def export_activity():
    """Eksport log aktiviti imbasan URL ke fail CSV (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    import csv
    from io import StringIO
    from flask import Response
    conn = db.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT username, url, urlDate, urlType, blockedFlag FROM Activity ORDER BY urlDate DESC")
    rows = cursor.fetchall()
    conn.close()
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['Username', 'URL', 'Date', 'Result', 'Blocked'])
    cw.writerows(rows)
    return Response(si.getvalue(), mimetype="text/csv", headers={"Content-disposition": "attachment; filename=activity_report.csv"})

@app.route("/admin/export_feedback")
def export_feedback():
    """Eksport semua feedback ke fail CSV (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    import csv
    from io import StringIO
    from flask import Response
    conn = db.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, name, timestamp, comment, type FROM feedback ORDER BY timestamp DESC")
    rows = cursor.fetchall()
    conn.close()
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'Username', 'Name', 'Timestamp', 'Comment', 'Type'])
    cw.writerows(rows)
    return Response(si.getvalue(), mimetype="text/csv", headers={"Content-disposition": "attachment; filename=feedback_report.csv"})

@app.route("/admin/export_blacklist")
def export_blacklist():
    """Eksport senarai blacklist ke fail CSV (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    import csv
    from io import StringIO
    from flask import Response
    rows = db.get_blacklist()
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'URL', 'Date Added'])
    cw.writerows(rows)
    return Response(si.getvalue(), mimetype="text/csv", headers={"Content-disposition": "attachment; filename=blacklist_report.csv"})

@app.route("/error", methods=['GET', 'POST'])
def error():
    """Imbas URL yang dihantar menggunakan scanner. Jika phishing, URL ditambah ke blacklist. Aktiviti direkod dan keputusan dipaparkan."""
    if request.method == "POST":
        url = request.form["url"]
        blocked, prediction_label, match_type = scanner.scan_url(url)
        username = session.get('username', 'Guest')
        url_type = "phishing" if blocked else "legit"
        if blocked:
            db.add_to_blacklist(url)
        db.log_activity(username, url, url_type, blocked, match_type)
        return render_template('outcome.html', prediction_label=prediction_label, url=url, user=username, blocked=blocked)
    return redirect(url_for('index'))

if __name__ == "__main__":
    db.create_db()
    app.run(debug=True)
