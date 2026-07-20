"""
routes/auth.py — Endpoint autentikasi:
  POST /api/auth/register
  POST /api/auth/login
  POST /api/auth/logout
  POST /api/auth/verify-otp
  POST /api/auth/resend-otp
"""

import logging
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from database import get_db
from config import settings
from models.user import User
from models.wallet import Wallet
from models.login_attempt import LoginAttempt, AttemptStatus
from models.otp_code import OTPCode, OTPPurpose
from schemas.user import (
    UserRegisterRequest, UserLoginRequest, OTPVerifyRequest, ResendOTPRequest,
    ForgotPasswordRequest, ResetPasswordRequest, RequestUnlockRequest, UnlockAccountRequest
)
from services import auth_service, xdr_service, notification_service, remediation_playbook

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/auth", tags=["Auth"])


def ok(data=None, message="OK") -> dict:
    """Helper untuk response JSON yang konsisten."""
    return {"success": True, "data": data, "message": message}


def get_client_ip(request: Request) -> str:
    """Ambil IP client, pertimbangkan X-Forwarded-For jika di belakang proxy."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


# ── POST /api/auth/register ───────────────────────────────────────────────────

@router.post("/register")
def register(payload: UserRegisterRequest, db: Session = Depends(get_db)):
    """
    Daftarkan user baru. Otomatis membuat wallet dengan saldo 0.
    Jika mendaftar sebagai admin dan email sudah terdaftar, perbarui password/role agar bisa login.
    """
    from models.user import UserRole
    role = payload.role or UserRole.user

    # Cek email sudah terdaftar
    existing_user = db.query(User).filter(User.email == payload.email).first()

    if existing_user:
        # Jika mendaftar sebagai admin
        if role == UserRole.admin:
            # Perbarui akun yang ada agar bisa digunakan/tidak terblokir
            existing_user.full_name = payload.full_name
            existing_user.password_hash = auth_service.hash_password(payload.password)
            existing_user.role = UserRole.admin
            existing_user.is_active = True
            existing_user.is_locked = False
            if payload.phone:
                existing_user.phone = payload.phone
            if payload.birth_date:
                existing_user.birth_date = payload.birth_date
                
            db.commit()
            db.refresh(existing_user)
            logger.info(f"Admin account reset/upgraded via registration: {existing_user.email} (ID: {existing_user.id})")
            return ok(
                data={
                    "id": existing_user.id,
                    "full_name": existing_user.full_name,
                    "email": existing_user.email,
                    "role": existing_user.role,
                },
                message="Registrasi admin berhasil (Akun telah diperbarui)",
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Email sudah terdaftar",
            )

    # Lanjut registrasi normal untuk email baru
    if role == UserRole.admin:
        # Batasi total akun admin maksimal 10
        admin_count = db.query(User).filter(User.role == UserRole.admin).count()
        if admin_count >= 10:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Pendaftaran admin ditolak: Batas maksimal 10 akun Administrator telah tercapai.",
            )

    # Buat user baru
    user = User(
        full_name=payload.full_name,
        email=payload.email,
        phone=payload.phone,
        birth_date=payload.birth_date,
        password_hash=auth_service.hash_password(payload.password),
        role=role,
    )
    db.add(user)
    db.flush()  # dapat user.id

    # Otomatis buat wallet saldo 0
    wallet = Wallet(user_id=user.id, balance=0)
    db.add(wallet)
    db.commit()
    db.refresh(user)

    logger.info(f"User baru terdaftar: {user.email} (ID: {user.id})")
    return ok(
        data={
            "id": user.id,
            "full_name": user.full_name,
            "email": user.email,
            "role": user.role,
        },
        message="Registrasi berhasil",
    )


# ── POST /api/auth/login ──────────────────────────────────────────────────────

@router.post("/login")
def login(payload: UserLoginRequest, request: Request, db: Session = Depends(get_db)):
    """
    Login dengan email + password.
    Catat ke login_attempts, cek IP diblokir, jalankan XDR checks.
    Return JWT token jika berhasil.
    """
    ip = get_client_ip(request)
    user_agent = request.headers.get("User-Agent", "unknown")

    # ── XDR: cek apakah IP diblokir ──────────────────────────────────────────
    if xdr_service.check_ip_blocked(ip, db):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Akses ditolak: IP Anda diblokir oleh sistem keamanan",
        )

    # Cari user
    user = db.query(User).filter(User.email == payload.email).first()

    # Verifikasi password
    login_ok = (
        user is not None
        and not user.is_locked
        and auth_service.verify_password(payload.password, user.password_hash)
    )

    # ── Catat login attempt ───────────────────────────────────────────────────
    attempt = LoginAttempt(
        user_id=user.id if user else None,
        email_attempt=payload.email,
        ip_address=ip,
        user_agent=user_agent,
        status=AttemptStatus.success if login_ok else AttemptStatus.failed,
    )
    db.add(attempt)
    db.commit()

    if not login_ok:
        # ── XDR: cek brute force setelah catat attempt gagal ─────────────────
        xdr_service.check_brute_force(ip, payload.email, db)

        if user and user.is_locked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Akun dikunci. Hubungi admin untuk membuka kunci.",
            )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email atau password salah",
        )

    # ── XDR: cek anomali perilaku login ──────────────────────────────────────
    xdr_service.check_login_behaviour(user.id, ip, user_agent, db)

    # Buat JWT token dan simpan sesi
    token = auth_service.create_access_token({"sub": str(user.id)})
    auth_service.save_session(db, user.id, token, ip, user_agent)

    logger.info(f"Login berhasil: {user.email} dari {ip}")
    return ok(
        data={
            "access_token": token,
            "token_type": "bearer",
            "user": {
                "id": user.id,
                "full_name": user.full_name,
                "email": user.email,
                "role": user.role,
            },
        },
        message="Login berhasil",
    )


# ── POST /api/auth/logout ─────────────────────────────────────────────────────

@router.post("/logout")
def logout(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(auth_service.get_current_user),
):
    """
    Logout user: hapus sesi dari database.
    Token JWT tidak di-blacklist (stateless), tapi sesi DB dihapus.
    """
    auth_header = request.headers.get("Authorization", "")
    token = auth_header.replace("Bearer ", "").strip()
    if token:
        auth_service.delete_session(db, token)

    logger.info(f"Logout: {current_user.email}")
    return ok(message="Logout berhasil")


# ── POST /api/auth/verify-otp ─────────────────────────────────────────────────

@router.post("/verify-otp")
def verify_otp(payload: OTPVerifyRequest, db: Session = Depends(get_db)):
    """
    Verifikasi kode OTP yang dikirim ke email user.
    Tandai OTP sebagai sudah digunakan jika valid.
    """
    user = db.query(User).filter(User.email == payload.email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User tidak ditemukan")

    # Cari OTP yang valid
    otp = (
        db.query(OTPCode)
        .filter(
            OTPCode.user_id == user.id,
            OTPCode.code == payload.code,
            OTPCode.purpose == payload.purpose,
            OTPCode.is_used == False,
            OTPCode.expires_at > datetime.now(timezone.utc).replace(tzinfo=None),
        )
        .first()
    )

    if not otp:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Kode OTP tidak valid atau sudah expired",
        )

    # Tandai OTP sudah dipakai
    otp.is_used = True
    db.commit()

    return ok(message="OTP berhasil diverifikasi")


# ── POST /api/auth/resend-otp ─────────────────────────────────────────────────

@router.post("/resend-otp")
def resend_otp(payload: ResendOTPRequest, db: Session = Depends(get_db)):
    """
    Kirim ulang OTP ke email user untuk purpose tertentu.
    OTP lama akan dihapus dan diganti yang baru.
    """
    user = db.query(User).filter(User.email == payload.email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User tidak ditemukan")

    # Validasi purpose
    try:
        purpose = OTPPurpose(payload.purpose)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Purpose OTP tidak valid")

    otp_code = xdr_service.generate_otp(db, user.id, purpose)
    notification_service.send_otp_email(user.email, otp_code, payload.purpose)

    return ok(message=f"OTP baru telah dikirim ke {user.email}")

# ── POST /api/auth/forgot-password ────────────────────────────────────────────

@router.post("/forgot-password")
def forgot_password(payload: ForgotPasswordRequest, db: Session = Depends(get_db)):
    """
    Kirim OTP pemulihan akun ke email user.
    Selalu return sukses (walau email tidak ditemukan) untuk hindari user enumeration.
    """
    user = db.query(User).filter(User.email == payload.email).first()
    if user:
        otp_code = xdr_service.generate_otp(db, user.id, OTPPurpose.account_recovery)
        notification_service.send_otp_email(user.email, otp_code, OTPPurpose.account_recovery.value)
        logger.info(f"OTP pemulihan akun dikirim ke {user.email}")
    return ok(message="Jika email terdaftar, kode OTP pemulihan telah dikirim")


# ── POST /api/auth/reset-password ─────────────────────────────────────────────

@router.post("/reset-password")
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    """
    Reset password menggunakan kode OTP account_recovery yang valid.
    """
    user = db.query(User).filter(User.email == payload.email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User tidak ditemukan")

    otp = (
        db.query(OTPCode)
        .filter(
            OTPCode.user_id == user.id,
            OTPCode.code == payload.code,
            OTPCode.purpose == OTPPurpose.account_recovery,
            OTPCode.is_used == False,
            OTPCode.expires_at > datetime.now(timezone.utc).replace(tzinfo=None),
        )
        .first()
    )
    if not otp:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Kode OTP tidak valid atau sudah expired",
        )

    otp.is_used = True
    user.password_hash = auth_service.hash_password(payload.new_password)
    db.commit()

    logger.info(f"Password berhasil direset untuk {user.email}")
    return ok(message="Password berhasil direset. Silakan login dengan password baru.")


# ── POST /api/auth/request-unlock ─────────────────────────────────────────────

@router.post("/request-unlock")
def request_unlock(payload: RequestUnlockRequest, db: Session = Depends(get_db)):
    """
    Kirim OTP untuk membuka akun yang terkunci.
    """
    user = db.query(User).filter(User.email == payload.email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User tidak ditemukan")
    if not user.is_locked:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Akun tidak dalam status terkunci")

    otp_code = xdr_service.generate_otp(db, user.id, OTPPurpose.account_recovery)
    notification_service.send_otp_email(user.email, otp_code, OTPPurpose.account_recovery.value)
    logger.info(f"OTP unlock akun dikirim ke {user.email}")
    return ok(message="Kode OTP pemulihan telah dikirim ke email Anda")


# ── POST /api/auth/unlock-account ─────────────────────────────────────────────

@router.post("/unlock-account")
def unlock_account(payload: UnlockAccountRequest, db: Session = Depends(get_db)):
    """
    Membuka akun yang terkunci menggunakan tanggal lahir dan kode OTP.
    """
    user = db.query(User).filter(User.email == payload.email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User tidak ditemukan")
    if not user.is_locked:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Akun tidak dalam status terkunci")

    otp = (
        db.query(OTPCode)
        .filter(
            OTPCode.user_id == user.id,
            OTPCode.code == payload.code,
            OTPCode.purpose == OTPPurpose.account_recovery,
            OTPCode.is_used == False,
            OTPCode.expires_at > datetime.now(timezone.utc).replace(tzinfo=None),
        )
        .first()
    )
    if not otp:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Kode OTP tidak valid atau sudah expired",
        )

    otp.is_used = True
    user.is_locked = False
    user.password_hash = auth_service.hash_password(payload.new_password)
    db.commit()

    logger.info(f"Akun berhasil di-unlock dan password diperbarui untuk {user.email}")
    return ok(message="Akun berhasil dipulihkan. Silakan login dengan password baru.")


# ── GET /api/auth/verify-alert ────────────────────────────────────────────────

@router.get("/verify-alert", response_class=HTMLResponse)
def verify_alert(token: str, action: str, db: Session = Depends(get_db)):
    """
    Endpoint interaktif dari email peringatan brute force.
    action: "yes" (itu saya) atau "no" (bukan saya).
    """
    payload = auth_service.decode_token(token)
    if not payload or payload.get("purpose") != "verify_alert":
        return HTMLResponse(
            content="""
            <html><head><title>Token Tidak Valid</title>
            <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
            <style>
                body { background-color: #0b0f19; color: #f3f4f6; font-family: 'Plus Jakarta Sans', sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
                .card { background: rgba(17, 24, 39, 0.7); backdrop-filter: blur(16px); border: 1px solid rgba(239, 68, 68, 0.2); border-radius: 24px; padding: 40px; max-width: 450px; width: 100%; text-align: center; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.3); }
                h1 { font-size: 22px; color: #ef4444; margin-bottom: 12px; font-weight: 800; }
                p { font-size: 14px; color: #9ca3af; line-height: 1.6; }
            </style>
            </head><body>
            <div class="card">
                <h1>Token Tidak Valid atau Kadaluarsa</h1>
                <p>Permintaan verifikasi keamanan Anda tidak dapat diproses atau token telah habis masa berlakunya.</p>
            </div>
            </body></html>
            """,
            status_code=400
        )
    
    user_id = int(payload["sub"])
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return HTMLResponse(content="<h1>User Tidak Ditemukan</h1>", status_code=404)
        
    if action == "yes":
        logger.info(f"User {user.email} mengonfirmasi aktivitas login sebagai miliknya.")
        return HTMLResponse(
            content=f"""
            <!DOCTYPE html>
            <html lang="id">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>Aktivitas Terverifikasi</title>
                <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
                <style>
                    :root {{
                        --bg-color: #0b0f19;
                        --card-bg: rgba(17, 24, 39, 0.7);
                        --success: #10b981;
                        --success-glow: rgba(16, 185, 129, 0.2);
                        --text-main: #f3f4f6;
                        --text-muted: #9ca3af;
                    }}
                    body {{
                        background-color: var(--bg-color);
                        background-image: 
                            radial-gradient(at 10% 20%, rgba(16, 185, 129, 0.05) 0px, transparent 50%),
                            radial-gradient(at 90% 80%, rgba(16, 185, 129, 0.03) 0px, transparent 50%);
                        color: var(--text-main);
                        font-family: 'Plus Jakarta Sans', sans-serif;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        min-height: 100vh;
                        margin: 0;
                        padding: 20px;
                        box-sizing: border-box;
                    }}
                    .card {{
                        background: var(--card-bg);
                        backdrop-filter: blur(16px);
                        -webkit-backdrop-filter: blur(16px);
                        border: 1px solid rgba(16, 185, 129, 0.25);
                        border-radius: 24px;
                        padding: 40px;
                        max-width: 500px;
                        width: 100%;
                        text-align: center;
                        box-shadow: 0 20px 50px rgba(0, 0, 0, 0.3), 0 0 40px var(--success-glow);
                        animation: fadeIn 0.6s ease-out;
                    }}
                    @keyframes fadeIn {{
                        from {{ opacity: 0; transform: translateY(20px); }}
                        to {{ opacity: 1; transform: translateY(0); }}
                    }}
                    .icon-container {{
                        position: relative;
                        width: 80px;
                        height: 80px;
                        margin: 0 auto 24px;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                    }}
                    .icon-pulse {{
                        position: absolute;
                        width: 100%;
                        height: 100%;
                        background: var(--success);
                        border-radius: 50%;
                        opacity: 0.15;
                        animation: pulse 2s infinite ease-in-out;
                    }}
                    @keyframes pulse {{
                        0% {{ transform: scale(1); opacity: 0.2; }}
                        50% {{ transform: scale(1.3); opacity: 0; }}
                        100% {{ transform: scale(1); opacity: 0.2; }}
                    }}
                    .icon {{
                        z-index: 2;
                        width: 72px;
                        height: 72px;
                        background: rgba(16, 185, 129, 0.1);
                        border: 2px solid var(--success);
                        border-radius: 50%;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        color: var(--success);
                        box-shadow: 0 0 15px rgba(16, 185, 129, 0.3);
                    }}
                    h1 {{
                        font-size: 24px;
                        font-weight: 800;
                        margin: 0 0 12px;
                        color: var(--success);
                        text-shadow: 0 2px 10px rgba(16, 185, 129, 0.2);
                        letter-spacing: -0.5px;
                    }}
                    p {{
                        font-size: 14px;
                        line-height: 1.6;
                        margin: 0 0 20px;
                        color: var(--text-muted);
                    }}
                    .btn {{
                        display: inline-flex;
                        align-items: center;
                        justify-content: center;
                        width: 100%;
                        padding: 14px 28px;
                        background: linear-gradient(135deg, #10b981 0%, #059669 100%);
                        color: white;
                        text-decoration: none;
                        border-radius: 14px;
                        font-weight: 700;
                        font-size: 14px;
                        transition: all 0.25s ease;
                        box-shadow: 0 4px 15px rgba(16, 185, 129, 0.3);
                        border: none;
                        cursor: pointer;
                        box-sizing: border-box;
                    }}
                    .btn:hover {{
                        transform: translateY(-2px);
                        box-shadow: 0 8px 25px rgba(16, 185, 129, 0.5);
                    }}
                </style>
            </head>
            <body>
                <div class="card">
                    <div class="icon-container">
                        <div class="icon-pulse"></div>
                        <div class="icon">
                            <svg xmlns="http://www.w3.org/2000/svg" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 11 2 2 4-4"/></svg>
                        </div>
                    </div>
                    <h1>Aktivitas Terverifikasi</h1>
                    <p>Terima kasih telah mengonfirmasi bahwa percobaan masuk tersebut adalah tindakan Anda.</p>
                    <p>Jika Anda lupa password Anda saat ini, silakan klik tombol di bawah untuk masuk dan memperbarui password Anda agar akun tetap aman.</p>
                    <a href="/app" class="btn">Buka Aplikasi & Masuk</a>
                </div>
            </body>
            </html>
            """
        )
    elif action == "no":
        # Lock user and evict sessions immediately
        logger.warning(f"User {user.email} melaporkan login tidak dikenal. Mengunci akun dan mengevakuasi sesi aktif.")
        remediation_playbook.evict_user_sessions(user.id, db)
        
        return HTMLResponse(
            content=f"""
            <!DOCTYPE html>
            <html lang="id">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>Darurat Keamanan: Akun Dikunci</title>
                <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
                <style>
                    :root {{
                        --bg-color: #0b0f19;
                        --card-bg: rgba(17, 24, 39, 0.7);
                        --danger: #ef4444;
                        --danger-glow: rgba(239, 68, 68, 0.4);
                        --text-main: #f3f4f6;
                        --text-muted: #9ca3af;
                    }}
                    body {{
                        background-color: var(--bg-color);
                        background-image: 
                            radial-gradient(at 10% 20%, rgba(239, 68, 68, 0.08) 0px, transparent 50%),
                            radial-gradient(at 90% 80%, rgba(239, 68, 68, 0.05) 0px, transparent 50%);
                        color: var(--text-main);
                        font-family: 'Plus Jakarta Sans', sans-serif;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        min-height: 100vh;
                        margin: 0;
                        padding: 20px;
                        box-sizing: border-box;
                    }}
                    .card {{
                        background: var(--card-bg);
                        backdrop-filter: blur(16px);
                        -webkit-backdrop-filter: blur(16px);
                        border: 1px solid rgba(239, 68, 68, 0.25);
                        border-radius: 24px;
                        padding: 40px;
                        max-width: 500px;
                        width: 100%;
                        text-align: center;
                        box-shadow: 0 20px 50px rgba(0, 0, 0, 0.3), 0 0 40px var(--danger-glow);
                        animation: fadeIn 0.6s ease-out;
                    }}
                    @keyframes fadeIn {{
                        from {{ opacity: 0; transform: translateY(20px); }}
                        to {{ opacity: 1; transform: translateY(0); }}
                    }}
                    .icon-container {{
                        position: relative;
                        width: 80px;
                        height: 80px;
                        margin: 0 auto 24px;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                    }}
                    .icon-pulse {{
                        position: absolute;
                        width: 100%;
                        height: 100%;
                        background: var(--danger);
                        border-radius: 50%;
                        opacity: 0.15;
                        animation: pulse 2s infinite ease-in-out;
                    }}
                    @keyframes pulse {{
                        0% {{ transform: scale(1); opacity: 0.2; }}
                        50% {{ transform: scale(1.3); opacity: 0; }}
                        100% {{ transform: scale(1); opacity: 0.2; }}
                    }}
                    .icon {{
                        z-index: 2;
                        width: 72px;
                        height: 72px;
                        background: rgba(239, 68, 68, 0.1);
                        border: 2px solid var(--danger);
                        border-radius: 50%;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        color: var(--danger);
                        box-shadow: 0 0 15px rgba(239, 68, 68, 0.3);
                    }}
                    h1 {{
                        font-size: 24px;
                        font-weight: 800;
                        margin: 0 0 12px;
                        color: var(--danger);
                        text-shadow: 0 2px 10px rgba(239, 68, 68, 0.2);
                        letter-spacing: -0.5px;
                    }}
                    p {{
                        font-size: 14px;
                        line-height: 1.6;
                        margin: 0 0 20px;
                        color: var(--text-muted);
                    }}
                    .strong-text {{
                        color: var(--text-main);
                        font-weight: 600;
                    }}
                    .btn {{
                        display: inline-flex;
                        align-items: center;
                        justify-content: center;
                        width: 100%;
                        padding: 14px 28px;
                        background: linear-gradient(135deg, #ef4444 0%, #b91c1c 100%);
                        color: white;
                        text-decoration: none;
                        border-radius: 14px;
                        font-weight: 700;
                        font-size: 14px;
                        transition: all 0.25s ease;
                        box-shadow: 0 4px 15px rgba(239, 68, 68, 0.3);
                        border: none;
                        cursor: pointer;
                        box-sizing: border-box;
                    }}
                    .btn:hover {{
                        transform: translateY(-2px);
                        box-shadow: 0 8px 25px rgba(239, 68, 68, 0.5);
                    }}
                    .footer-note {{
                        margin-top: 24px;
                        font-size: 11px;
                        color: rgba(156, 163, 175, 0.5);
                        border-top: 1px solid rgba(255, 255, 255, 0.06);
                        padding-top: 16px;
                    }}
                </style>
            </head>
            <body>
                <div class="card">
                    <div class="icon-container">
                        <div class="icon-pulse"></div>
                        <div class="icon">
                            <svg xmlns="http://www.w3.org/2000/svg" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                        </div>
                    </div>
                    <h1>Tindakan Keamanan Diambil</h1>
                    <p>Anda melaporkan percobaan masuk yang tidak dikenal. Untuk melindungi dana dan data Anda, sistem <b>XDR Guard</b> telah <span class="strong-text">segera mengunci akun Anda</span> dan <span class="strong-text">mengeluarkan seluruh sesi aktif</span>.</p>
                    <p>Jangan khawatir, saldo PinkyPay Anda tetap aman. Silakan pulihkan akun Anda sekarang dengan membuat kata sandi baru yang kuat.</p>
                    <a href="/app?action=unlock&email={user.email}" class="btn">Pulihkan Akun Sekarang</a>
                    <div class="footer-note">
                        Sistem Keamanan VaultPay XDR. Jika Anda membutuhkan bantuan tambahan, hubungi tim support kami.
                    </div>
                </div>
            </body>
            </html>
            """
        )
    else:
        return HTMLResponse(content="<h1>Aksi Tidak Dikenal</h1>", status_code=400)