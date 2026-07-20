"""
auth_service.py — Layanan autentikasi: JWT, bcrypt, dan manajemen sesi.
Menangani pembuatan token, verifikasi token, dan current user dependency.
"""

import hashlib
import logging
from datetime import datetime, timedelta
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from config import settings
from database import get_db
from models.user import User, UserRole
from models.user_session import UserSession

logger = logging.getLogger(__name__)

# ── Password Hashing ──────────────────────────────────────────────────────────
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ── Bearer token extractor ────────────────────────────────────────────────────
bearer_scheme = HTTPBearer()


def hash_password(password: str) -> str:
    """Hash password dengan bcrypt."""
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    """Verifikasi password plain terhadap hash bcrypt."""
    return pwd_context.verify(plain, hashed)


def create_access_token(data: dict) -> str:
    """
    Buat JWT access token dengan expiry dari settings.
    data harus mengandung 'sub' (user ID sebagai string).
    """
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode["exp"] = expire
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_token(token: str) -> Optional[dict]:
    """
    Decode dan validasi JWT token.
    Return payload dict, atau None jika token invalid/expired.
    """
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        return payload
    except JWTError:
        return None


def hash_token(token: str) -> str:
    """SHA256 hash dari token untuk disimpan di database (bukan token asli)."""
    return hashlib.sha256(token.encode()).hexdigest()


def save_session(db: Session, user_id: int, token: str, ip: str, device_info: str):
    """Simpan sesi login ke tabel user_sessions."""
    expires_at = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    session = UserSession(
        user_id=user_id,
        token_hash=hash_token(token),
        ip_address=ip,
        device_info=device_info[:500] if device_info else None,
        expires_at=expires_at,
    )
    db.add(session)
    db.commit()


def delete_session(db: Session, token: str):
    """Hapus sesi saat logout."""
    token_h = hash_token(token)
    db.query(UserSession).filter(UserSession.token_hash == token_h).delete()
    db.commit()


# ── FastAPI Dependencies ──────────────────────────────────────────────────────

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """
    Dependency untuk mendapatkan user yang sedang login.
    Validasi JWT dan pastikan sesi masih aktif.
    Raise 401 jika token invalid atau sesi tidak ditemukan.
    """
    token = credentials.credentials
    payload = decode_token(token)

    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token tidak valid atau sudah expired",
        )

    user_id = int(payload["sub"])
    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User tidak ditemukan")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Akun tidak aktif")

    if user.is_locked:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Akun dikunci")

    # Validasi sesi di database
    token_h = hash_token(token)
    session = (
        db.query(UserSession)
        .filter(
            UserSession.token_hash == token_h,
            UserSession.expires_at > datetime.utcnow(),
        )
        .first()
    )
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sesi tidak valid atau sudah logout",
        )

    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """
    Dependency tambahan untuk memastikan user adalah admin.
    Raise 403 jika bukan admin.
    """
    if current_user.role != UserRole.admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Akses hanya untuk admin",
        )
    return current_user
