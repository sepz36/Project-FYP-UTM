"""Notifikasi emel kepada admin PhishinGuard melalui Resend HTTPS API.

Port SMTP (587/465) sering disekat di platform awan (Railway), jadi emel dihantar
melalui HTTPS ke https://api.resend.com/emails. Tetapan dibaca daripada
pembolehubah persekitaran SAHAJA (tiada fail konfigurasi dalam folder projek):

    RESEND_API_KEY            kunci API Resend (bermula dengan re_)
    RESEND_FROM_EMAIL         penghantar, cth. "PhishinGuard <onboarding@resend.dev>"
    PHISHINGUARD_ADMIN_EMAIL  emel admin penerima notifikasi
    APP_TIMEZONE              (pilihan) zon masa dalam emel, lalai Asia/Kuala_Lumpur

Jika tetapan tidak lengkap, notifikasi dilangkau secara senyap supaya sistem tetap
berfungsi. Emel dihantar oleh thread pool (2 pekerja) supaya pengguna tidak perlu
menunggu, dan sebarang ralat penghantaran hanya dicetak ke log.
"""
import datetime
import os
from concurrent.futures import ThreadPoolExecutor
from zoneinfo import ZoneInfo

import requests

RESEND_API_URL = 'https://api.resend.com/emails'
RESEND_TIMEOUT = 10    # saat
TIME_FORMAT = '%d-%m-%Y %H:%M:%S'
DEFAULT_FROM = 'PhishinGuard <onboarding@resend.dev>'

# Boleh ditukar kepada False (cth. semasa ujian) supaya emel dihantar serta-merta
SEND_IN_BACKGROUND = True

_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix='notifier')


def load_config():
    """Baca tetapan Resend daripada pembolehubah persekitaran."""
    return {
        'RESEND_API_KEY': os.environ.get('RESEND_API_KEY', '').strip(),
        'RESEND_FROM_EMAIL': os.environ.get('RESEND_FROM_EMAIL', '').strip() or DEFAULT_FROM,
        'PHISHINGUARD_ADMIN_EMAIL': os.environ.get('PHISHINGUARD_ADMIN_EMAIL', '').strip(),
    }


def _now_text():
    try:
        tz = ZoneInfo(os.environ.get('APP_TIMEZONE', 'Asia/Kuala_Lumpur'))
    except Exception:
        tz = datetime.timezone.utc
    return datetime.datetime.now(tz).strftime(TIME_FORMAT)


def _send(subject, body, config):
    """Hantar satu emel teks biasa melalui Resend. Ralat ditangkap supaya aplikasi tidak terjejas."""
    try:
        r = requests.post(
            RESEND_API_URL,
            headers={'Authorization': f"Bearer {config['RESEND_API_KEY']}",
                     'Content-Type': 'application/json'},
            json={'from': config['RESEND_FROM_EMAIL'],
                  'to': [config['PHISHINGUARD_ADMIN_EMAIL']],
                  'subject': subject,
                  'text': body},
            timeout=RESEND_TIMEOUT,
        )
        if r.status_code >= 300:
            print(f"[Notifikasi] Resend menolak emel '{subject}': HTTP {r.status_code} {r.text[:300]}")
            return False
        return True
    except Exception as e:
        print(f"[Notifikasi] Gagal hantar emel '{subject}': {e}")
        return False


def send_admin_email(subject, body):
    """Hantar emel kepada admin jika tetapan lengkap. Pulangkan True jika emel dijadualkan/dihantar."""
    config = load_config()
    if not (config['RESEND_API_KEY'] and config['PHISHINGUARD_ADMIN_EMAIL']):
        return False
    if SEND_IN_BACKGROUND:
        _executor.submit(_send, subject, body, config)
    else:
        _send(subject, body, config)
    return True


def notify_new_user(name, username, email, age):
    """Notifikasi kepada admin apabila pengguna baharu mendaftar."""
    now = _now_text()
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
    now = _now_text()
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
