"""PhishinGuard - aplikasi web Flask (v2 production).

Lapisan keselamatan:
- ProxyFix (di belakang reverse proxy Railway) + sesi selamat (HttpOnly, SameSite, Secure)
- CSRF (Flask-WTF) untuk semua borang POST
- Rate limiting (Flask-Limiter) untuk /signup, /login dan imbasan /error
- @login_required / @admin_required pada semua laluan terlindung
- Security headers (nosniff, X-Frame-Options, Referrer-Policy, HSTS dalam production)
- /health untuk healthcheck Railway
Semua SQL berada dalam database.py (DAL).
"""
import csv
import datetime
import os
import re
import warnings
from functools import wraps
from io import StringIO
from zoneinfo import ZoneInfo

from flask import Flask, Response, jsonify, request, render_template, session, redirect, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

import database as db
import scanner
import notifier

warnings.filterwarnings('ignore')

IS_PRODUCTION = os.environ.get('FLASK_ENV', '').lower() == 'production'

app = Flask(__name__)
# Railway meletakkan aplikasi di belakang reverse proxy HTTPS
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)


def load_secret_key():
    """Dapatkan secret_key untuk menandatangani sesi (cookie) dan token CSRF.
    1. Pembolehubah persekitaran PHISHINGUARD_SECRET_KEY (WAJIB dalam production).
    2. Pembangunan lokal sahaja: baca fail .secret_key; jika tiada, jana kunci rawak 256-bit."""
    key = os.environ.get('PHISHINGUARD_SECRET_KEY', '').strip()
    if key:
        return key
    if IS_PRODUCTION:
        raise RuntimeError("PHISHINGUARD_SECRET_KEY must be set when FLASK_ENV=production")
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
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=IS_PRODUCTION,
    PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=12),
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,     # 1 MB - borang aplikasi ini kecil
    WTF_CSRF_TIME_LIMIT=None,               # token sah sepanjang hayat sesi (12 jam)
)

csrf = CSRFProtect(app)
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    storage_uri=os.environ.get('RATELIMIT_STORAGE_URI', 'memory://'),
    default_limits=[],
)


# ----------------------------------------------------------------------
# Zon masa: pangkalan data simpan UTC, paparan dalam APP_TIMEZONE (lalai MYT)
# ----------------------------------------------------------------------
def _app_tz():
    try:
        return ZoneInfo(os.environ.get('APP_TIMEZONE', 'Asia/Kuala_Lumpur'))
    except Exception:
        return ZoneInfo('Asia/Kuala_Lumpur')


def format_dt(value, fmt='%Y-%m-%d %H:%M'):
    """Tukar masa UTC (datetime atau teks dari SQLite) kepada zon masa aplikasi."""
    if value is None or value == '':
        return ''
    if isinstance(value, str):
        try:
            value = datetime.datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
        except ValueError:
            return value[:16]
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=datetime.timezone.utc)
        return value.astimezone(_app_tz()).strftime(fmt)
    return str(value)


app.jinja_env.filters['fmt_dt'] = format_dt


# ----------------------------------------------------------------------
# Security headers
# ----------------------------------------------------------------------
@app.after_request
def set_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    if IS_PRODUCTION:
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    return response


# ----------------------------------------------------------------------
# Kawalan akses
# ----------------------------------------------------------------------
# Halaman yang masih boleh dibuka walaupun pengguna belum tukar kata laluan sementara
PASSWORD_CHANGE_ALLOWED = {'change_password', 'logout', 'static', 'landing', 'login', 'health'}
# Laluan yang tidak perlu semakan database langsung
SKIP_AUTH_STATE = {'static', 'health'}

MIN_PASSWORD_LENGTH = 6
USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{3,32}$')
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
RESERVED_USERNAMES = {'admin', 'root', 'system', 'guest', 'administrator'}


@app.before_request
def load_user_state():
    """Satu query sahaja bagi setiap permintaan: kemas kini role daripada database dan
    paksa tukar kata laluan selepas admin reset. Akaun yang telah dipadam dilog keluar."""
    if request.endpoint in SKIP_AUTH_STATE:
        return None
    username = session.get('username')
    if not username:
        return None
    state = db.get_user_auth_state(username)
    if state is None:
        session.clear()
        return None
    role, must_change = state
    session['role'] = 'admin' if username == 'admin' else role
    if must_change and request.endpoint not in PASSWORD_CHANGE_ALLOWED:
        return redirect(url_for('change_password'))
    return None


def is_admin():
    """Semak sama ada pengguna semasa mempunyai akses admin."""
    return bool(session.get('username')) and (session.get('role') == 'admin' or session.get('username') == 'admin')


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get('username'):
            return redirect(url_for('login', message="Please login to continue"))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get('username'):
            return redirect(url_for('login', message="Please login to continue"))
        if not is_admin():
            return redirect(url_for('index'))
        return view(*args, **kwargs)
    return wrapper


def _csv_response(header, rows, filename):
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(header)
    cw.writerows(rows)
    return Response(si.getvalue(), mimetype="text/csv",
                    headers={"Content-disposition": f"attachment; filename={filename}"})


# ----------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------
@app.route("/health")
@csrf.exempt
@limiter.exempt
def health():
    """Healthcheck Railway: pangkalan data boleh dihubungi dan model ML dimuatkan."""
    db_ok = db.ping()
    model_ok = scanner.gbc is not None
    status = {'status': 'ok' if (db_ok and model_ok) else 'error',
              'db': 'ok' if db_ok else 'error',
              'model': 'loaded' if model_ok else 'missing'}
    return jsonify(status), (200 if db_ok and model_ok else 503)


@app.route("/")
@app.route("/landing")
def landing():
    """Paparkan halaman utama (landing page)."""
    return render_template("landing.html")


def validate_signup(username, email, password, name, age):
    """Pulangkan mesej ralat (str) atau None jika semua input sah."""
    if not USERNAME_RE.match(username):
        return "Username must be 3-32 characters (letters, numbers, . _ - only)."
    if username.lower() in RESERVED_USERNAMES:
        return "This username is reserved. Please choose another."
    if not name or len(name) > 100:
        return "Please enter your name (max 100 characters)."
    if not EMAIL_RE.match(email) or len(email) > 254:
        return "Please enter a valid email address."
    try:
        age_value = int(age)
    except (TypeError, ValueError):
        return "Age must be a number."
    if not 1 <= age_value <= 120:
        return "Age must be between 1 and 120."
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if db.get_user(username):
        return "User already exists!"
    if db.get_user_by_email(email):
        return "This email is already registered."
    return None


@app.route("/signup", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def signup():
    """Daftar akaun pengguna baharu selepas validasi input."""
    if request.method == "POST":
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        name = request.form.get('name', '').strip()
        age = request.form.get('age', '').strip()

        error = validate_signup(username, email, password, name, age)
        if error:
            return render_template('login.html', message=error)

        db.insert_user(username, email, password, name, int(age))
        notifier.notify_new_user(name, username, email, age)
        return render_template('login.html', message="Account successfully created")
    return render_template('login.html')


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    """Sahkan username dan password pengguna, kemudian simpan sesi dan redirect ke dashboard."""
    if request.method == "POST":
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = db.get_user(username)

        if user and db.verify_password(user[3], password):
            session.clear()          # elak session fixation
            session.permanent = True
            session['username'] = username
            session['role'] = user[6] if len(user) > 6 and user[6] else ('admin' if username == 'admin' else 'user')
            if db.must_change_password(username):
                return redirect(url_for('change_password'))
            return redirect(url_for('index'))
        return render_template('login.html', message="Invalid username or password!")
    return render_template('login.html', message=request.args.get('message'))


@app.route('/publishfeedback', methods=["GET", "POST"])
@login_required
def publishfeedback():
    """Terima dan simpan maklum balas (feedback) daripada pengguna."""
    if request.method == 'POST':
        feedback = request.form.get('feedback', '').strip()
        feedback_type = request.form.get('feedback_type', 'General').strip()[:50] or 'General'
        if not feedback:
            return render_template('publishfeedback.html', message='Please write your feedback first.')
        db.add_feedback(session['username'], feedback[:5000], feedback_type)
        return render_template('publishfeedback.html', message='Thank you for your feedback!')
    return render_template('publishfeedback.html')


@app.route('/feedback')
@login_required
def feedback():
    """Paparkan senarai maklum balas terkini."""
    rows = db.get_latest_comments()
    return render_template('feedback.html', rows=rows)


@app.route('/index')
@login_required
def index():
    """Halaman utama selepas login. Admin lihat statistik keseluruhan, pengguna biasa lihat statistik sendiri."""
    user = session['username']
    if is_admin():
        phishing_count, legit_count = db.get_url_counts()
        total_count = phishing_count + legit_count
    else:
        phishing_count, legit_count = db.get_url_counts_each_user(user)
        total_count = db.get_url_total_counts_each_user(user)
    return render_template('index_admin.html', user=user, x=total_count, y=phishing_count, z=legit_count)


@app.route("/logout", methods=["POST"])
def logout():
    """Padam sesi pengguna dan kembali ke halaman landing."""
    session.clear()
    return redirect(url_for('landing'))


@app.route("/contact")
def contact():
    """Paparkan halaman hubungi kami (contact) dengan maklumat yang diurus oleh admin."""
    return render_template("contact.html", contacts=db.get_contact_info())


@app.route("/admin/update_contact", methods=["POST"])
@admin_required
def admin_update_contact():
    """Kemas kini maklumat halaman Contact Us (admin sahaja)."""
    db.update_contact_info({f[0]: request.form.get(f[0], '')[:200] for f in db.CONTACT_FIELDS
                            if request.form.get(f[0], '').strip()})
    return redirect(url_for('admin_panel', tab='contact', saved=1))


@app.route("/profile")
@login_required
def profile():
    """Paparkan profil pengguna beserta statistik imbasan URL miliknya."""
    user = session['username']
    rows = db.get_user_profile(user)
    phishing_count, legit_count = db.get_url_counts_each_user(user)
    total_count = db.get_url_total_counts_each_user(user)
    return render_template("profile.html", x=total_count, y=phishing_count, z=legit_count, rows=rows,
                           password_changed=request.args.get('password_changed') == '1')


@app.route("/change_password", methods=["GET", "POST"])
@login_required
def change_password():
    """Pengguna tukar kata laluan sendiri. Wajib selepas admin reset kata laluan."""
    username = session['username']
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
@login_required
def dashboard():
    """Paparkan dashboard dengan jumlah URL phishing/legit, jumlah komen dan URL terkini."""
    phishing_count, legit_count = db.get_url_counts()
    comment_count = db.get_comment_counts()
    urls = db.get_latest_urls()
    return render_template("dashboard.html", legit_count=legit_count, phishing_count=phishing_count,
                           comment_count=comment_count, latest_urls=urls)


@app.route("/admin_panel")
@admin_required
def admin_panel():
    """Panel admin: paparkan semua pengguna, feedback, log aktiviti dan blacklist (admin sahaja)."""
    return render_template("admin_panel.html", all_users=db.get_all_users(), all_feedback=db.get_all_feedback(),
                           all_logs=db.get_all_activity(), blacklist=db.get_blacklist(),
                           keywords=db.get_keywords(), contacts=db.get_contact_info(),
                           contact_saved=request.args.get('saved') == '1')


@app.route("/admin/delete_user/<username>", methods=["POST"])
@admin_required
def delete_user(username):
    """Padam pengguna beserta semua aktiviti dan feedback miliknya (akaun admin utama/sendiri tidak boleh dipadam)."""
    if username == 'admin' or username == session.get('username'):
        return redirect(url_for('index'))
    db.delete_user_cascade(username)
    return redirect(url_for('admin_panel'))


@app.route("/admin/delete_feedback/<int:id>", methods=["POST"])
@admin_required
def delete_feedback(id):
    """Padam satu feedback berdasarkan ID (admin sahaja)."""
    db.delete_feedback(id)
    return redirect(url_for('admin_panel', tab='feedback'))


@app.route("/search")
@login_required
def search():
    """Cari URL dalam log aktiviti. Admin boleh cari semua rekod, pengguna biasa hanya rekod sendiri."""
    search_query = request.args.get('q', '').strip()[:200]
    results = []
    if search_query:
        results = db.search_activity(search_query, None if is_admin() else session['username'])
    return render_template('search_results.html', results=results, search_query=search_query)


@app.route("/admin/blacklist", methods=["GET"])
@admin_required
def admin_blacklist():
    """Paparkan senarai URL dalam blacklist (admin sahaja)."""
    return render_template("admin_blacklist.html", blacklist=db.get_blacklist())


@app.route("/admin/add_blacklist", methods=["POST"])
@admin_required
def add_blacklist():
    """Tambah URL baharu ke dalam blacklist (admin sahaja)."""
    url = request.form.get("url", "").strip()
    if url:
        db.add_to_blacklist(url[:scanner.MAX_URL_LENGTH])
    return redirect(url_for('admin_panel', tab='blacklist'))


@app.route("/admin/remove_blacklist", methods=["POST"])
@admin_required
def remove_blacklist():
    """Buang URL daripada blacklist berdasarkan ID (admin sahaja)."""
    item_id = request.form.get("id", "")
    if item_id.isdigit():
        db.remove_blacklist(int(item_id))
    return redirect(url_for('admin_panel', tab='blacklist'))


@app.route("/admin/keywords", methods=["GET"])
@admin_required
def admin_keywords():
    """Paparkan senarai kata kunci (keyword) phishing (admin sahaja)."""
    return render_template("admin_keywords.html", keywords=db.get_keywords())


@app.route("/admin/add_keyword", methods=["POST"])
@admin_required
def add_keyword():
    """Tambah kata kunci phishing baharu (admin sahaja)."""
    word = request.form.get("keyword", "").strip()
    if word:
        db.add_keyword(word[:100])
    return redirect(url_for('admin_panel', tab='keywords'))


@app.route("/admin/remove_keyword", methods=["POST"])
@admin_required
def remove_keyword():
    """Buang kata kunci berdasarkan ID (admin sahaja)."""
    item_id = request.form.get("id", "")
    if item_id.isdigit():
        db.remove_keyword(int(item_id))
    return redirect(url_for('admin_panel', tab='keywords'))


@app.route("/admin/reset_password", methods=["POST"])
@admin_required
def admin_reset_password():
    """Tetapkan semula kata laluan pengguna (admin sahaja)."""
    username = request.form.get("username")
    new_password = request.form.get("new_password")
    if username and new_password:
        db.reset_user_password(username, new_password)
    return redirect(url_for('admin_panel'))


@app.route("/admin/update_role", methods=["POST"])
@admin_required
def admin_update_role():
    """Tukar peranan (role) pengguna kepada 'admin' atau 'user' (admin sahaja).
    Akaun 'admin' utama dan akaun sendiri tidak boleh ditukar supaya admin tidak terkunci keluar."""
    username = request.form.get("username")
    role = request.form.get("role")
    if (username and role in ('admin', 'user')
            and username != 'admin' and username != session.get('username')):
        db.update_user_role(username, role)
    return redirect(url_for('admin_panel'))


@app.route("/admin/export_users")
@admin_required
def export_users():
    """Eksport senarai pengguna ke fail CSV (admin sahaja)."""
    return _csv_response(['ID', 'Username', 'Email', 'Name', 'Age', 'Role'],
                         db.get_users_for_export(), "users_report.csv")


@app.route("/admin/export_activity")
@admin_required
def export_activity():
    """Eksport log aktiviti imbasan URL ke fail CSV (admin sahaja)."""
    rows = [(u, url, format_dt(d, '%Y-%m-%d %H:%M:%S'), t, b) for u, url, d, t, b in db.get_activity_for_export()]
    return _csv_response(['Username', 'URL', 'Date', 'Result', 'Blocked'], rows, "activity_report.csv")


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

    generated = format_dt(datetime.datetime.now(datetime.timezone.utc))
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
@admin_required
def export_users_pdf():
    """Eksport senarai pengguna ke fail PDF (admin sahaja)."""
    rows = [(u, e, n, a, ('admin' if u == 'admin' else r).upper()) for u, e, n, a, r in db.get_users_for_pdf()]
    admins = sum(1 for r in rows if r[4] == 'ADMIN')
    return build_pdf_report("User Report",
                            [f"Total users: {len(rows)}", f"Admins: {admins}", f"Users: {len(rows) - admins}"],
                            ['Username', 'Email', 'Name', 'Age', 'Role'], rows,
                            [45, 80, 80, 15, 25], wrap_cols=(0, 1, 2), colour_col=4,
                            filename="users_report.pdf")


@app.route("/admin/export_feedback_pdf")
@admin_required
def export_feedback_pdf():
    """Eksport semua feedback ke fail PDF (admin sahaja)."""
    rows = [(u, t, format_dt(ts), c) for u, t, ts, c in db.get_feedback_for_pdf()]
    types = {}
    for r in rows:
        types[r[1]] = types.get(r[1], 0) + 1
    summary = [f"Total feedback: {len(rows)}"] + [f"{k}: {v}" for k, v in sorted(types.items())]
    return build_pdf_report("User Feedback Report", summary,
                            ['User', 'Type', 'Date', 'Comment'], rows,
                            [35, 28, 32, 160], wrap_cols=(0, 3),
                            filename="feedback_report.pdf")


@app.route("/admin/export_activity_pdf")
@admin_required
def export_activity_pdf():
    """Eksport log aktiviti imbasan URL ke fail PDF (admin sahaja)."""
    rows = [(u, url, format_dt(d), str(t or '').upper(), 'Yes' if b else 'No')
            for u, url, d, t, b in db.get_activity_for_export()]
    phishing = sum(1 for r in rows if r[3] == 'PHISHING')
    return build_pdf_report("Global Scan Activity Report",
                            [f"Total scans: {len(rows)}", f"Phishing: {phishing}", f"Legit: {len(rows) - phishing}"],
                            ['User', 'URL', 'Date', 'Result', 'Blocked'], rows,
                            [30, 135, 35, 22, 18], wrap_cols=(0, 1), colour_col=3,
                            filename="activity_report.pdf")


@app.route("/admin/export_blacklist_pdf")
@admin_required
def export_blacklist_pdf():
    """Eksport senarai blacklist ke fail PDF (admin sahaja)."""
    rows = [(r[1], format_dt(r[2])) for r in db.get_blacklist()]
    return build_pdf_report("Blacklist Report", [f"Total blacklisted URLs: {len(rows)}"],
                            ['URL Pattern', 'Date Added'], rows,
                            [200, 40], wrap_cols=(0,),
                            filename="blacklist_report.pdf")


@app.route("/admin/export_feedback")
@admin_required
def export_feedback():
    """Eksport semua feedback ke fail CSV (admin sahaja)."""
    rows = [(i, u, n, format_dt(ts, '%Y-%m-%d %H:%M:%S'), c, t) for i, u, n, ts, c, t in db.get_all_feedback()]
    return _csv_response(['ID', 'Username', 'Name', 'Timestamp', 'Comment', 'Type'], rows, "feedback_report.csv")


@app.route("/admin/export_blacklist")
@admin_required
def export_blacklist():
    """Eksport senarai blacklist ke fail CSV (admin sahaja)."""
    rows = [(i, url, format_dt(d, '%Y-%m-%d %H:%M:%S')) for i, url, d in db.get_blacklist()]
    return _csv_response(['ID', 'URL', 'Date Added'], rows, "blacklist_report.csv")


@app.route("/error", methods=['GET', 'POST'])
@login_required
@limiter.limit("15 per minute", methods=["POST"])
def error():
    """Imbas URL yang dihantar menggunakan scanner. Jika ML kesan phishing >= 90%, URL ditambah ke blacklist.
    Input tidak sah (bukan http/https) dan alamat rangkaian dalaman (SSRF) TIDAK direkod."""
    if request.method != "POST":
        return redirect(url_for('index'))
    url = request.form.get("url", "").strip()
    if not url:
        return redirect(url_for('index'))
    blocked, prediction_label, match_type, unsafe_percentage = scanner.scan_url_detailed(url)
    username = session['username']
    display_url = scanner.normalize_url(url)
    if scanner.should_record(match_type):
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
            notifier.notify_phishing_detected(username, display_url, prediction_label, match_type)
    # Butang "Visit" hanya untuk URL http/https yang sah dan tidak disekat
    visit_url = display_url if scanner.should_record(match_type) and scanner.is_valid_http_url(display_url) else None
    return render_template('outcome.html', prediction_label=prediction_label, url=visit_url,
                           user=username, blocked=blocked)


if __name__ == "__main__":
    db.create_db()
    db.bootstrap_admin()
    app.run(debug=not IS_PRODUCTION)
