"""
notification_service.py — Layanan pengiriman email via SMTP.
Digunakan untuk OTP, alert brute force, dan notifikasi blokir akun.
"""

import smtplib
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from config import settings

logger = logging.getLogger(__name__)


def send_email(to: str, subject: str, body: str, html_body: str = None) -> bool:
    """
    Kirim email via SMTP.
    Return True jika berhasil, False jika gagal (tidak raise exception).
    """
    if not settings.SMTP_USER or not settings.SMTP_PASSWORD:
        logger.warning("SMTP belum dikonfigurasi — email tidak dikirim.")
        return False

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = settings.SMTP_FROM or settings.SMTP_USER
        msg["To"] = to

        # Kirim sebagai HTML dan plain text
        part_plain = MIMEText(body, "plain")
        
        if html_body:
            part_html = MIMEText(html_body, "html")
        else:
            part_html = MIMEText(f"<pre style='font-family:sans-serif'>{body}</pre>", "html")
            
        msg.attach(part_plain)
        msg.attach(part_html)

        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT) as server:
            server.ehlo()
            server.starttls()
            server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            server.sendmail(msg["From"], [to], msg.as_string())

        logger.info(f"Email terkirim ke {to}: {subject}")
        return True

    except Exception as e:
        logger.error(f"Gagal kirim email ke {to}: {e}")
        return False


def send_brute_force_alert(user_email: str, ip: str, attempt_count: int, token: str) -> bool:
    """
    Template email peringatan brute force untuk user dengan verifikasi interaktif.
    """
    subject = f"[{settings.APP_NAME}] Peringatan Keamanan: Percobaan Login Mencurigakan"
    
    # URL Verifikasi
    url_yes = f"http://127.0.0.1:8000/api/auth/verify-alert?token={token}&action=yes"
    url_no = f"http://127.0.0.1:8000/api/auth/verify-alert?token={token}&action=no"

    body = f"""Halo,

Kami mendeteksi {attempt_count} percobaan login gagal ke akun Anda dalam 10 menit terakhir.

Detail:
- IP Address  : {ip}
- Jumlah Gagal: {attempt_count}
- Waktu       : Baru saja

Apakah ini Anda yang mencoba login?

YA, ITU SAYA: {url_yes}
BUKAN, ITU BUKAN SAYA: {url_no}

Jika Anda tidak merespon dan percobaan login terus gagal, akun Anda akan dikunci otomatis demi keamanan.

Salam,
Tim Keamanan {settings.APP_NAME}
"""

    html_body = f"""
    <html>
    <body style="font-family:sans-serif; color:#333; line-height:1.6;">
        <p>Halo,</p>
        <p>Kami mendeteksi <b>{attempt_count} percobaan login gagal</b> ke akun Anda dalam 10 menit terakhir.</p>
        <div style="background:#f4f4f5; padding:15px; border-radius:8px; margin-bottom:20px;">
            <b>Detail:</b><br>
            - IP Address: {ip}<br>
            - Jumlah Gagal: {attempt_count}<br>
            - Waktu: Baru saja
        </div>
        <p>Apakah ini Anda yang mencoba login?</p>
        <div style="margin: 25px 0;">
            <a href="{url_yes}" style="display:inline-block; padding:12px 24px; background:#10B981; color:#fff; text-decoration:none; border-radius:6px; font-weight:bold; margin-right:15px;">YA, ITU SAYA</a>
            <a href="{url_no}" style="display:inline-block; padding:12px 24px; background:#EF4444; color:#fff; text-decoration:none; border-radius:6px; font-weight:bold;">BUKAN, ITU BUKAN SAYA</a>
        </div>
        <p style="color:#666; font-size:12px;">Jika Anda tidak merespon dan percobaan login terus gagal, akun Anda akan dikunci otomatis demi keamanan.</p>
        <p>Salam,<br>Tim Keamanan {settings.APP_NAME}</p>
    </body>
    </html>
    """

    return send_email(user_email, subject, body, html_body=html_body)


def send_otp_email(user_email: str, otp_code: str, purpose: str) -> bool:
    """
    Kirim kode OTP 6 digit ke email user.
    purpose: login_verify / account_recovery / transaction_verify
    """
    purpose_label = {
        "login_verify": "Verifikasi Login",
        "account_recovery": "Pemulihan Akun",
        "transaction_verify": "Verifikasi Transaksi",
    }.get(purpose, "Verifikasi")

    subject = f"[{settings.APP_NAME}] Kode OTP {purpose_label}"
    body = f"""Halo,

Kode OTP Anda untuk {purpose_label}:

    ╔══════════════╗
    ║   {otp_code}   ║
    ╚══════════════╝

Kode ini berlaku selama {settings.OTP_EXPIRE_MINUTES} menit.
Jangan bagikan kode ini kepada siapapun, termasuk petugas kami.

Jika Anda tidak merasa meminta kode ini, abaikan email ini.

Salam,
Tim {settings.APP_NAME}
"""
    return send_email(user_email, subject, body)


def send_block_notification(user_email: str, ip: str) -> bool:
    """
    Kirim notifikasi ke user bahwa akun mereka dikunci karena terlalu banyak percobaan login gagal.
    """
    subject = f"[{settings.APP_NAME}] Akun Anda Telah Dikunci"
    body = f"""Halo,

Akun Anda telah dikunci secara otomatis oleh sistem keamanan kami
karena terlalu banyak percobaan login gagal dari IP: {ip}

Untuk membuka kunci akun, silakan hubungi admin atau gunakan fitur pemulihan akun.

Salam,
Tim Keamanan {settings.APP_NAME}
"""
    return send_email(user_email, subject, body)


def send_admin_alert(subject: str, body: str) -> bool:
    """
    Kirim notifikasi ke email admin untuk alert kritikal.
    """
    return send_email(settings.ADMIN_EMAIL, f"[ADMIN ALERT] {subject}", body)


def send_anomaly_transaction_alert(user_email: str, amount: float) -> bool:
    """
    Notifikasi ke user bahwa transaksi mereka ditahan karena anomali.
    """
    subject = f"[{settings.APP_NAME}] Transaksi Anda Ditahan - Verifikasi Diperlukan"
    body = f"""Halo,

Sistem keamanan kami mendeteksi transaksi mencurigakan:
- Jumlah: Rp {amount:,.2f}

Transaksi ini ditahan sementara. Cek email Anda untuk kode OTP verifikasi.
Masukkan kode OTP tersebut untuk melanjutkan transaksi.

Jika Anda tidak melakukan transaksi ini, hubungi admin segera.

Salam,
Tim Keamanan {settings.APP_NAME}
"""
    return send_email(user_email, subject, body)


def send_login_anomaly_alert(user_email: str, ip: str, user_agent: str) -> bool:
    """
    Notifikasi login dari perangkat/lokasi yang tidak dikenal.
    """
    subject = f"[{settings.APP_NAME}] Login dari Perangkat Baru Terdeteksi"
    body = f"""Halo,

Kami mendeteksi login ke akun Anda dari perangkat atau lokasi baru:
- IP Address: {ip}
- Browser/Device: {user_agent}

Jika ini bukan Anda, segera ganti password dan hubungi admin.

Salam,
Tim Keamanan {settings.APP_NAME}
"""
    return send_email(user_email, subject, body)
