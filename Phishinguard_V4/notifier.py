"""Notifikasi emel kepada admin PhishinGuard (teks biasa, melalui Gmail SMTP).

Tetapan dibaca daripada pembolehubah persekitaran; jika tiada, daripada fail
.email_config (format KEY=VALUE, satu baris setiap tetapan) dalam folder projek:

    PHISHINGUARD_SMTP_USER      emel Gmail penghantar, cth. akaun.anda@gmail.com
    PHISHINGUARD_SMTP_PASSWORD  Gmail App Password 16 aksara (BUKAN kata laluan biasa)
    PHISHINGUARD_ADMIN_EMAIL    emel admin penerima notifikasi
    PHISHINGUARD_SMTP_HOST      (pilihan) lalai smtp.gmail.com
    PHISHINGUARD_SMTP_PORT      (pilihan) lalai 587

Jika tetapan tidak lengkap, notifikasi dilangkau secara senyap supaya sistem tetap
berfungsi seperti biasa. Emel dihantar dalam thread berasingan supaya pengguna tidak
perlu menunggu SMTP, dan sebarang ralat penghantaran hanya dicetak ke konsol.
"""
import datetime
import os
import smtplib
import threading
from email.message import EmailMessage

CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.email_config')
TIME_FORMAT = '%d-%m-%Y %H:%M:%S'

# Boleh ditukar kepada False (cth. semasa ujian) supaya emel dihantar serta-merta
SEND_IN_BACKGROUND = True


def load_config():
    """Gabungkan tetapan daripada fail .email_config dan pembolehubah persekitaran (env lebih diutamakan)."""
    config = {}
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    key, value = line.split('=', 1)
                    config[key.strip()] = value.strip()
    for key in ('PHISHINGUARD_SMTP_USER', 'PHISHINGUARD_SMTP_PASSWORD', 'PHISHINGUARD_ADMIN_EMAIL',
                'PHISHINGUARD_SMTP_HOST', 'PHISHINGUARD_SMTP_PORT'):
        if os.environ.get(key):
            config[key] = os.environ[key]
    return config


def _send(subject, body, config):
    """Hantar satu emel teks biasa. Ralat ditangkap supaya aplikasi tidak terjejas."""
    try:
        msg = EmailMessage()
        msg['Subject'] = subject
        msg['From'] = config['PHISHINGUARD_SMTP_USER']
        msg['To'] = config['PHISHINGUARD_ADMIN_EMAIL']
        msg.set_content(body)
        host = config.get('PHISHINGUARD_SMTP_HOST', 'smtp.gmail.com')
        port = int(config.get('PHISHINGUARD_SMTP_PORT', 587))
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.starttls()
            server.login(config['PHISHINGUARD_SMTP_USER'], config['PHISHINGUARD_SMTP_PASSWORD'])
            server.send_message(msg)
    except Exception as e:
        print(f"[Notifikasi] Gagal hantar emel '{subject}': {e}")


def send_admin_email(subject, body):
    """Hantar emel kepada admin jika tetapan lengkap. Pulangkan True jika emel dijadualkan/dihantar."""
    config = load_config()
    required = ('PHISHINGUARD_SMTP_USER', 'PHISHINGUARD_SMTP_PASSWORD', 'PHISHINGUARD_ADMIN_EMAIL')
    if not all(config.get(k) for k in required):
        return False
    if SEND_IN_BACKGROUND:
        threading.Thread(target=_send, args=(subject, body, config), daemon=True).start()
    else:
        _send(subject, body, config)
    return True


def notify_new_user(name, username, email, age):
    """Notifikasi kepada admin apabila pengguna baharu mendaftar."""
    now = datetime.datetime.now().strftime(TIME_FORMAT)
    subject = f"[PhishinGuard] Pendaftaran Pengguna Baharu: {username}"
    body = (
        "Salam Admin,\n"
        "\n"
        "Seorang pengguna baharu telah mendaftar di sistem PhishinGuard.\n"
        "\n"
        "Butiran Pengguna:\n"
        f"- Nama Penuh : {name}\n"
        f"- Username   : {username}\n"
        f"- Emel       : {email}\n"
        f"- Umur       : {age}\n"
        f"- Masa Daftar: {now}\n"
        "\n"
        "Sila log masuk ke Admin Panel untuk melihat maklumat lanjut.\n"
        "\n"
        "Terima kasih,\n"
        "Sistem Notifikasi PhishinGuard\n"
    )
    return send_admin_email(subject, body)


def notify_phishing_detected(username, url, prediction_label, match_type):
    """Notifikasi kepada admin apabila URL yang diimbas dikesan 100% phishing."""
    now = datetime.datetime.now().strftime(TIME_FORMAT)
    subject = f"[PhishinGuard] Amaran: URL 100% Phishing Dikesan oleh {username}"
    body = (
        "Salam Admin,\n"
        "\n"
        "Sistem PhishinGuard telah mengesan URL yang 100% phishing semasa imbasan pengguna.\n"
        "\n"
        "Butiran Imbasan:\n"
        f"- Pengguna   : {username}\n"
        f"- URL        : {url}\n"
        f"- Keputusan  : {prediction_label}\n"
        f"- Kaedah     : {match_type}\n"
        f"- Masa Imbas : {now}\n"
        "\n"
        "URL ini telah ditambah ke dalam Blacklist secara automatik.\n"
        "Sila log masuk ke Admin Panel untuk melihat maklumat lanjut.\n"
        "\n"
        "Terima kasih,\n"
        "Sistem Notifikasi PhishinGuard\n"
    )
    return send_admin_email(subject, body)
