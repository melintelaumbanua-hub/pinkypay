"""
xdr_service.py — Extended Detection and Response (XDR) Security Service.
Mengimplementasikan deteksi otomatis ancaman:
  - Brute force login (MITRE T1110)
  - Anomali transaksi (MITRE T1048)
  - Anomali perilaku login (MITRE T1078)
  - Pemblokiran IP

Setiap deteksi memicu respons otomatis: alert, OTP, atau blokir.
"""

import logging
import random
import string
from datetime import datetime, timedelta, timezone
from typing import Optional
from sqlalchemy.orm import Session
from sqlalchemy import func # Auto-fixed typo

from config import settings
from models.login_attempt import LoginAttempt, AttemptStatus
from models.security_alert import SecurityAlert, AlertType, AlertSeverity
from models.blocked_ip import BlockedIP, BlockedBy
from models.otp_code import OTPCode, OTPPurpose
from models.user import User
from models.transaction import Transaction, TransactionStatus
from services import notification_service, auth_service, behavioural_math, correlation_engine, ebpf_service, remediation_playbook

logger = logging.getLogger(__name__)


# ── Helper: Log Alert ─────────────────────────────────────────────────────────

def log_alert(
    db: Session,
    alert_type: AlertType,
    severity: AlertSeverity,
    description: str,
    mitre_technique: str,
    user_id: Optional[int] = None,
    ip_address: Optional[str] = None,
) -> SecurityAlert:
    """
    Simpan security alert ke database.
    Dipanggil oleh semua fungsi deteksi XDR.
    """
    alert = SecurityAlert(
        user_id=user_id,
        alert_type=alert_type,
        severity=severity,
        ip_address=ip_address,
        description=description,
        mitre_technique=mitre_technique,
        is_resolved=False,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    logger.warning(f"[XDR ALERT] {severity.upper()} | {alert_type} | {description}")
    return alert


# ── Helper: Generate & Store OTP ─────────────────────────────────────────────

def generate_otp(db: Session, user_id: int, purpose: OTPPurpose) -> str:
    """
    Generate kode OTP 6 digit, simpan ke database, dan return kodenya.
    OTP lama dengan purpose yang sama akan dihapus terlebih dahulu.
    """
    # Hapus OTP lama yang belum dipakai untuk user dan purpose yang sama
    db.query(OTPCode).filter(
        OTPCode.user_id == user_id,
        OTPCode.purpose == purpose,
        OTPCode.is_used == False,
    ).delete()

    code = "".join(random.choices(string.digits, k=6))
    expires_at = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=settings.OTP_EXPIRE_MINUTES)

    otp = OTPCode(
        user_id=user_id,
        code=code,
        purpose=purpose,
        is_used=False,
        expires_at=expires_at,
    )
    db.add(otp)
    db.commit()
    return code


# ── 1. Brute Force Detection (MITRE T1110) ────────────────────────────────────

def check_brute_force(ip: str, email: str, db: Session) -> dict:
    """
    Deteksi percobaan brute force login — alur keamanan 2 tahap:

    Level 1 (≥3 gagal dalam 30 menit):
        → Kirim email WARNING ke pemilik akun asli
        → "Ada percobaan login mencurigakan ke akun Anda"
        → Alert severity: MEDIUM

    Critical (≥6 gagal):
        → Kunci akun secara otomatis + blokir IP
        → Kirim email notifikasi blokir ke pemilik akun asli
        → Kirim alert ke admin
        → Alert severity: CRITICAL

    Return dict dengan status dan aksi yang diambil.
    """
    window_start = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=settings.BRUTE_FORCE_WINDOW_MINUTES)

    # Hitung login gagal dari IP ini dalam window
    fail_count = (
        db.query(func.count(LoginAttempt.id))
        .filter(
            LoginAttempt.ip_address == ip,
            LoginAttempt.status == AttemptStatus.failed,
            LoginAttempt.attempted_at >= window_start,
        )
        .scalar()
        or 0
    )

    # Hitung juga per-email (untuk kasus attacker ganti IP)
    email_fail_count = (
        db.query(func.count(LoginAttempt.id))
        .filter(
            LoginAttempt.email_attempt == email,
            LoginAttempt.status == AttemptStatus.failed,
            LoginAttempt.attempted_at >= window_start,
        )
        .scalar()
        or 0
    )

    # Ambil jumlah tertinggi (IP atau per-email)
    effective_count = max(fail_count, email_fail_count)
    result = {"action": "none", "fail_count": effective_count}

    # Cari user berdasarkan email
    user = db.query(User).filter(User.email == email).first()

    if effective_count >= settings.BRUTE_FORCE_CRITICAL:
        # ── CRITICAL (≥6): Auto-blokir akun ─────────────────────────────
        # Kunci akun user (IP diblokir manual oleh admin)
        if user and not user.is_locked:
            user.is_locked = True
            db.commit()
            # Kirim notifikasi blokir ke pemilik akun asli
            notification_service.send_block_notification(user.email, ip)
            # Alert ke admin
            notification_service.send_admin_alert(
                subject=f"🚨 Akun Dikunci Otomatis — {email}",
                body=(
                    f"Akun {email} telah dikunci otomatis oleh sistem Cyber Security XDR.\n"
                    f"IP Penyerang: {ip}\n"
                    f"Jumlah percobaan gagal: {effective_count}\n"
                    f"Window waktu: {settings.BRUTE_FORCE_WINDOW_MINUTES} menit\n\n"
                    f"Akun dapat di-unblock via admin dashboard atau oleh user melalui fitur pemulihan akun."
                ),
            )
        else:
            db.commit()

        log_alert(
            db=db,
            alert_type=AlertType.brute_force,
            severity=AlertSeverity.critical,
            description=f"🔒 AKUN DIKUNCI OTOMATIS — {email} dari IP {ip}: {effective_count} gagal login dalam {settings.BRUTE_FORCE_WINDOW_MINUTES} menit. Email notifikasi blokir dikirim ke pemilik akun.",
            mitre_technique="T1110",
            user_id=user.id if user else None,
            ip_address=ip,
        )
        result["action"] = "account_locked"

    elif effective_count >= settings.BRUTE_FORCE_LEVEL1:
        # ── LEVEL 1 (≥3): Email peringatan ke pemilik akun asli ───────────────
        if user:
            # Generate JWT token for interactive verification
            token = auth_service.create_access_token({"sub": str(user.id), "purpose": "verify_alert"})
            notification_service.send_brute_force_alert(user.email, ip, effective_count, token)

        log_alert(
            db=db,
            alert_type=AlertType.brute_force,
            severity=AlertSeverity.medium,
            description=f"⚠️ Brute force terdeteksi — {email} dari IP {ip}: {effective_count} percobaan gagal. Email peringatan dikirim ke pemilik akun asli.",
            mitre_technique="T1110",
            user_id=user.id if user else None,
            ip_address=ip,
        )
        result["action"] = "warning_email_sent"

    # Trigger correlation engine
    correlation_engine.run_correlation(db, target_ip=ip)
    return result



# ── 2. Transaction Anomaly Detection (MITRE T1048) ────────────────────────────

def check_transaction_anomaly(user_id: int, amount: float, db: Session) -> bool:
    """
    Deteksi transaksi anomali menggunakan machine learning scikit-learn (StandardScaler & IsolationForest).
    Flag transaksi jika berada 3 standard deviasi di luar baseline perilaku pengguna.
    """
    ml_res = behavioural_math.check_transaction_anomaly_ml(user_id, amount, db)
    
    if ml_res["is_anomaly"]:
        # Ambil data user untuk kirim OTP
        user = db.query(User).filter(User.id == user_id).first()
        if user:
            otp_code = generate_otp(db, user.id, OTPPurpose.transaction_verify)
            notification_service.send_otp_email(user.email, otp_code, "transaction_verify")
            notification_service.send_anomaly_transaction_alert(user.email, amount)

        log_alert(
            db=db,
            alert_type=AlertType.anomaly_transaction,
            severity=AlertSeverity.high,
            description=ml_res["details"],
            mitre_technique="T1048",
            user_id=user_id,
        )
        
        # Run correlation engine
        correlation_engine.run_correlation(db, target_user_id=user_id)
        return True  # anomali — tahan transaksi

    return False  # normal


# ── 3. IP Block Check ─────────────────────────────────────────────────────────

def check_ip_blocked(ip: str, db: Session) -> bool:
    """
    Periksa apakah IP ada di daftar blokir dan belum kadaluarsa.
    Return True jika IP diblokir (request harus ditolak).
    """
    block = db.query(BlockedIP).filter(BlockedIP.ip_address == ip).first()
    if not block:
        return False

    # Cek apakah blokir sudah expired
    if block.expires_at and block.expires_at < datetime.now(timezone.utc).replace(tzinfo=None):
        # Hapus blokir yang sudah expired
        db.delete(block)
        db.commit()
        return False

    return True  # IP masih diblokir


# ── 4. Login Behaviour Analysis (MITRE T1078) ─────────────────────────────────

def check_login_behaviour(user_id: int, ip: str, user_agent: str, db: Session) -> bool:
    """
    Deteksi anomali perilaku login dengan membandingkan IP dan user_agent
    dengan 5 login sukses terakhir user.

    Jika IP dan user_agent berbeda semua dari historis:
      - Catat sebagai anomaly_login
      - Kirim notifikasi ke user

    Return True jika anomali terdeteksi.
    """
    # Ambil 5 login sukses terakhir user
    recent_logins = (
        db.query(LoginAttempt)
        .filter(
            LoginAttempt.user_id == user_id,
            LoginAttempt.status == AttemptStatus.success,
        )
        .order_by(LoginAttempt.attempted_at.desc())
        .limit(5)
        .all()
    )

    # Belum ada historis login — tidak bisa dibandingkan
    if not recent_logins:
        return False

    known_ips = {la.ip_address for la in recent_logins}
    known_uas = {la.user_agent for la in recent_logins if la.user_agent}

    ip_known = ip in known_ips
    ua_known = user_agent in known_uas

    # Jika KEDUANYA berbeda dari semua historis — anomali
    if not ip_known and not ua_known:
        user = db.query(User).filter(User.id == user_id).first()
        if user:
            notification_service.send_login_anomaly_alert(user.email, ip, user_agent)

        log_alert(
            db=db,
            alert_type=AlertType.anomaly_login,
            severity=AlertSeverity.medium,
            description=(
                f"Login anomali user {user_id}: "
                f"IP baru '{ip}' & device baru '{user_agent[:80]}'"
            ),
            mitre_technique="T1078",
            user_id=user_id,
            ip_address=ip,
        )
        # Run correlation engine
        correlation_engine.run_correlation(db, target_ip=ip, target_user_id=user_id)
        return True

    return False


# ── 5. Manual Block / Unblock IP ─────────────────────────────────────────────

def block_ip(
    ip: str,
    reason: str,
    db: Session,
    expires_at: Optional[datetime] = None,
    blocked_by: BlockedBy = BlockedBy.admin,
) -> BlockedIP:
    """
    Blokir IP secara manual oleh admin atau sistem. Jika sudah ada, update reason.
    Juga mendaftarkan IP ke firewall dan eBPF.
    """
    # Trigger local firewall and kernel level eBPF blocks
    remediation_playbook.block_ip_firewall(ip)
    ebpf_service.register_blocked_ip(ip)

    existing = db.query(BlockedIP).filter(BlockedIP.ip_address == ip).first()
    if existing:
        existing.reason = reason
        existing.expires_at = expires_at
        existing.blocked_by = blocked_by
        db.commit()
        db.refresh(existing)
        return existing

    block = BlockedIP(
        ip_address=ip,
        reason=reason,
        blocked_by=blocked_by,
        expires_at=expires_at,
    )
    db.add(block)
    db.commit()
    db.refresh(block)
    return block


def unblock_ip(ip: str, db: Session) -> bool:
    """
    Hapus blokir IP. Return True jika berhasil, False jika IP tidak ditemukan.
    """
    block = db.query(BlockedIP).filter(BlockedIP.ip_address == ip).first()
    if not block:
        return False
        
    # Unblock at local firewall and eBPF
    remediation_playbook.unblock_ip_firewall(ip)
    ebpf_service.unregister_blocked_ip(ip)
    
    db.delete(block)
    db.commit()
    return True
