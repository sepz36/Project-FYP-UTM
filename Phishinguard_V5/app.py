
#importing required libraries
import numpy as np
import os
from flask import Flask, request, render_template, session, redirect, url_for
import datetime
import warnings
import database as db
import scanner
import notifier

warnings.filterwarnings('ignore')

app = Flask(__name__)


def load_secret_key():
    """Dapatkan secret_key untuk menandatangani sesi (cookie) Flask.
    1. Guna pembolehubah persekitaran PHISHINGUARD_SECRET_KEY jika ada (untuk server sebenar).
    2. Jika tiada, baca fail .secret_key; jika fail belum wujud, jana kunci rawak 256-bit dan simpan.
    Kunci tidak lagi ditulis terus dalam kod sumber."""
    key = os.environ.get('PHISHINGUARD_SECRET_KEY')
    if key:
        return key
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.secret_key')
    if os.path.exists(path):
        with open(path, encoding='utf-8') as f:
            key = f.read().strip()
        if key:
            return key
    import secrets
    key = secrets.token_hex(32)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(key)
    return key

app.secret_key = load_secret_key()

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

# Halaman yang masih boleh dibuka walaupun pengguna belum tukar kata laluan sementara
PASSWORD_CHANGE_ALLOWED = {'change_password', 'logout', 'static', 'landing', 'login'}

@app.before_request
def enforce_password_change():
    """Jika admin telah reset kata laluan, pengguna mesti tukar kata laluan dahulu
    sebelum boleh guna halaman lain."""
    username = session.get('username')
    if username and request.endpoint not in PASSWORD_CHANGE_ALLOWED and db.must_change_password(username):
        return redirect(url_for('change_password'))

MIN_PASSWORD_LENGTH = 6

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
        notifier.notify_new_user(name, username, email, age)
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

        if user and db.verify_password(user[3], password):
            session['username'] = username
            session['role'] = user[6] if len(user) > 6 and user[6] else ('admin' if username == 'admin' else 'user')
            if db.must_change_password(username):
                return redirect(url_for('change_password'))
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
    """Paparkan halaman hubungi kami (contact) dengan maklumat yang diurus oleh admin."""
    return render_template("contact.html", contacts=db.get_contact_info())

@app.route("/admin/update_contact", methods=["POST"])
def admin_update_contact():
    """Kemas kini maklumat halaman Contact Us (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    db.update_contact_info({f[0]: request.form.get(f[0], '') for f in db.CONTACT_FIELDS
                            if request.form.get(f[0], '').strip()})
    return redirect(url_for('admin_panel', tab='contact', saved=1))

@app.route("/profile")
def profile():
    """Paparkan profil pengguna beserta statistik imbasan URL miliknya."""
    user = session.get('username')
    if not user:
        return redirect(url_for('login', message="Please login to view your profile"))

    rows = db.get_user_profile(user)
    phishing_count, legit_count = db.get_url_counts_each_user(user)
    total_count = db.get_url_total_counts_each_user(user)

    return render_template("profile.html", x=total_count, y=phishing_count, z=legit_count, rows=rows,
                           password_changed=request.args.get('password_changed') == '1')

@app.route("/change_password", methods=["GET", "POST"])
def change_password():
    """Pengguna tukar kata laluan sendiri. Wajib selepas admin reset kata laluan."""
    username = session.get('username')
    if not username:
        return redirect(url_for('login'))

    forced = db.must_change_password(username)
    if request.method == "POST":
        current = request.form.get('current_password', '')
        new = request.form.get('new_password', '')
        confirm = request.form.get('confirm_password', '')
        user = db.get_user(username)

        error = None
        if not user or not db.verify_password(user[3], current):
            error = "Current password is incorrect."
        elif len(new) < MIN_PASSWORD_LENGTH:
            error = f"New password must be at least {MIN_PASSWORD_LENGTH} characters."
        elif new != confirm:
            error = "New password and confirmation do not match."
        elif new == current:
            error = "New password must be different from the current password."

        if error:
            return render_template('change_password.html', forced=forced, error=error)

        db.change_user_password(username, new)
        return redirect(url_for('profile', password_changed=1))

    return render_template('change_password.html', forced=forced)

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
    keywords = db.get_keywords()

    return render_template("admin_panel.html", all_users=all_users, all_feedback=all_feedback, all_logs=all_logs,
                           blacklist=blacklist, keywords=keywords, contacts=db.get_contact_info(),
                           contact_saved=request.args.get('saved') == '1')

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
    return redirect(url_for('admin_panel', tab='keywords'))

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
    return redirect(url_for('admin_panel', tab='keywords'))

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

@app.route("/admin/update_role", methods=["POST"])
def admin_update_role():
    """Tukar peranan (role) pengguna kepada 'admin' atau 'user' (admin sahaja).
    Akaun 'admin' utama dan akaun sendiri tidak boleh ditukar supaya admin tidak terkunci keluar."""
    if not is_admin():
        return redirect(url_for('index'))
    username = request.form.get("username")
    role = request.form.get("role")
    if (username and role in ('admin', 'user')
            and username != 'admin' and username != session.get('username')):
        db.update_user_role(username, role)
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
    cursor.execute("SELECT id, username, email, name, age, COALESCE(role, 'user') FROM users")
    users = cursor.fetchall()
    conn.close()
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'Username', 'Email', 'Name', 'Age', 'Role'])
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

def build_pdf_report(title, summary, headers, rows, col_widths_mm, wrap_cols=(), colour_col=None, filename="report.pdf"):
    """Jana laporan PDF (A4 landscape) dengan reka bentuk seragam untuk semua tab Admin Panel.
    - wrap_cols: indeks lajur yang teksnya panjang (dibalut ke baris baharu)
    - colour_col: indeks lajur keputusan; PHISHING/ADMIN diwarnakan merah, LEGIT hijau"""
    from io import BytesIO
    from flask import Response
    from xml.sax.saxutils import escape
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, Image
    from reportlab.lib.utils import ImageReader

    buf = BytesIO()
    page_w = landscape(A4)[0]
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=15*mm, rightMargin=15*mm,
                            topMargin=15*mm, bottomMargin=15*mm, title=f"PhishinGuard - {title}")
    styles = getSampleStyleSheet()
    cell = ParagraphStyle('cell', parent=styles['Normal'], fontSize=8, leading=10)
    title_style = ParagraphStyle('title', parent=styles['Title'], textColor=colors.HexColor('#cf0404'),
                                 alignment=0, spaceAfter=4)

    generated = datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
    summary_text = " &nbsp;|&nbsp; ".join([f"Generated: {generated}"] + [escape(str(x)) for x in summary])
    heading = [Paragraph(f"PhishinGuard - {escape(title)}", title_style),
               Paragraph(summary_text, styles['Normal'])]

    # Header: logo PhishinGuard di kiri, tajuk + ringkasan di kanan
    logo_path = os.path.join(app.root_path, 'static', 'img', 'phishinguardlogo.png')
    if os.path.exists(logo_path):
        logo_h = 28*mm
        img_w, img_h = ImageReader(logo_path).getSize()
        logo_w = logo_h * img_w / img_h   # kekalkan nisbah aspek
        header = Table([[Image(logo_path, width=logo_w, height=logo_h), heading]],
                       colWidths=[logo_w + 6*mm, None])
        header.setStyle(TableStyle([
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 0),
            ('LINEBELOW', (0, 0), (-1, 0), 1, colors.HexColor('#cf0404')),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story = [header, Spacer(1, 6*mm)]
    else:
        story = heading + [Spacer(1, 8*mm)]

    data = [['#'] + list(headers)]
    for i, r in enumerate(rows, 1):
        line = [str(i)]
        for c, v in enumerate(r):
            text = '' if v is None else str(v)
            line.append(Paragraph(escape(text), cell) if c in wrap_cols else text)
        data.append(line)
    if len(data) == 1:
        data.append(['', 'No records'] + [''] * (len(headers) - 1))

    widths = [12*mm] + [w*mm for w in col_widths_mm]
    table = Table(data, colWidths=widths, repeatRows=1)
    style = [
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#cf0404')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 8),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f3f4f6')]),
        ('GRID', (0, 0), (-1, -1), 0.25, colors.HexColor('#d1d5db')),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]
    if colour_col is not None:
        col = colour_col + 1   # +1 kerana lajur '#'
        for i, row in enumerate(data[1:], 1):
            value = str(row[col]).upper()
            if value in ('PHISHING', 'ADMIN'):
                style += [('TEXTCOLOR', (col, i), (col, i), colors.HexColor('#dc2626')),
                          ('FONTNAME', (col, i), (col, i), 'Helvetica-Bold')]
            elif value == 'LEGIT':
                style += [('TEXTCOLOR', (col, i), (col, i), colors.HexColor('#16a34a')),
                          ('FONTNAME', (col, i), (col, i), 'Helvetica-Bold')]
    table.setStyle(TableStyle(style))
    story.append(table)

    def footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont('Helvetica', 8)
        canvas.setFillColor(colors.grey)
        canvas.drawRightString(page_w - 15*mm, 8*mm, f"Page {doc_.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return Response(buf.getvalue(), mimetype="application/pdf",
                    headers={"Content-disposition": f"attachment; filename={filename}"})

@app.route("/admin/export_users_pdf")
def export_users_pdf():
    """Eksport senarai pengguna ke fail PDF (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    conn = db.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT username, email, name, age, COALESCE(role, 'user') FROM users ORDER BY id")
    rows = [(u, e, n, a, ('admin' if u == 'admin' else r).upper()) for u, e, n, a, r in cursor.fetchall()]
    conn.close()
    admins = sum(1 for r in rows if r[4] == 'ADMIN')
    return build_pdf_report("User Report",
                            [f"Total users: {len(rows)}", f"Admins: {admins}", f"Users: {len(rows) - admins}"],
                            ['Username', 'Email', 'Name', 'Age', 'Role'], rows,
                            [45, 80, 80, 15, 25], wrap_cols=(0, 1, 2), colour_col=4,
                            filename="users_report.pdf")

@app.route("/admin/export_feedback_pdf")
def export_feedback_pdf():
    """Eksport semua feedback ke fail PDF (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    conn = db.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT username, COALESCE(type, 'General'), timestamp, comment FROM feedback ORDER BY timestamp DESC")
    rows = [(u, t, str(ts or '')[:16], c) for u, t, ts, c in cursor.fetchall()]
    conn.close()
    types = {}
    for r in rows:
        types[r[1]] = types.get(r[1], 0) + 1
    summary = [f"Total feedback: {len(rows)}"] + [f"{k}: {v}" for k, v in sorted(types.items())]
    return build_pdf_report("User Feedback Report", summary,
                            ['User', 'Type', 'Date', 'Comment'], rows,
                            [35, 28, 32, 160], wrap_cols=(0, 3),
                            filename="feedback_report.pdf")

@app.route("/admin/export_activity_pdf")
def export_activity_pdf():
    """Eksport log aktiviti imbasan URL ke fail PDF (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    conn = db.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT username, url, urlDate, urlType, blockedFlag FROM Activity ORDER BY urlDate DESC")
    rows = [(u, url, str(d or '')[:16], str(t or '').upper(), 'Yes' if b else 'No')
            for u, url, d, t, b in cursor.fetchall()]
    conn.close()
    phishing = sum(1 for r in rows if r[3] == 'PHISHING')
    return build_pdf_report("Global Scan Activity Report",
                            [f"Total scans: {len(rows)}", f"Phishing: {phishing}", f"Legit: {len(rows) - phishing}"],
                            ['User', 'URL', 'Date', 'Result', 'Blocked'], rows,
                            [30, 135, 35, 22, 18], wrap_cols=(0, 1), colour_col=3,
                            filename="activity_report.pdf")

@app.route("/admin/export_blacklist_pdf")
def export_blacklist_pdf():
    """Eksport senarai blacklist ke fail PDF (admin sahaja)."""
    if not is_admin():
        return redirect(url_for('index'))
    rows = [(r[1], str(r[2] or '')[:16]) for r in db.get_blacklist()]
    return build_pdf_report("Blacklist Report", [f"Total blacklisted URLs: {len(rows)}"],
                            ['URL Pattern', 'Date Added'], rows,
                            [200, 40], wrap_cols=(0,),
                            filename="blacklist_report.pdf")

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
    """Imbas URL yang dihantar menggunakan scanner. Jika ML kesan phishing >= 90%, URL ditambah ke blacklist. Aktiviti direkod dan keputusan dipaparkan."""
    if request.method == "POST":
        url = request.form["url"]
        blocked, prediction_label, match_type, unsafe_percentage = scanner.scan_url_detailed(url)
        username = session.get('username', 'Guest')
        if match_type == "Unverified":
            # Laman tidak dapat dihubungi: bukan phishing dan bukan legit, jadi tidak dikira dalam statistik
            url_type = "unverified"
        else:
            url_type = "phishing" if blocked else "legit"
        # Hanya URL yang dikesan ML dengan keyakinan >= 90% dimasukkan ke Blacklist secara automatik
        if scanner.should_auto_blacklist(blocked, match_type, unsafe_percentage):
            db.add_to_blacklist(url)
        db.log_activity(username, url, url_type, blocked, match_type)
        # Notifikasi admin hanya jika model ML mengesan URL ini 100% phishing
        if unsafe_percentage == 100:
            notifier.notify_phishing_detected(username, scanner.normalize_url(url), prediction_label, match_type)
        # Guna URL lengkap (dengan https://) supaya butang "Visit" tidak jadi pautan relatif ke 127.0.0.1:5000/...
        return render_template('outcome.html', prediction_label=prediction_label, url=scanner.normalize_url(url), user=username, blocked=blocked)
    return redirect(url_for('index'))

if __name__ == "__main__":
    db.create_db()
    app.run(debug=True)
