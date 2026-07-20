"""
models/user.py — Model tabel `users`.
Menyimpan data akun pengguna termasuk status aktif, terkunci, dan role.
"""

import enum
from datetime import datetime
from sqlalchemy import Column, Integer, String, Boolean, Enum, DateTime
from sqlalchemy.orm import relationship
from database import Base


class UserRole(str, enum.Enum):
    user = "user"
    admin = "admin"


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(150), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    phone = Column(String(20), nullable=True)
    birth_date = Column(String(20), nullable=True)           # format: YYYY-MM-DD
    password_hash = Column(String(255), nullable=False)
    is_active: bool = Column(Boolean, default=True) # type: ignore
    is_locked: bool = Column(Boolean, default=False) # type: ignore
    role = Column(Enum(UserRole), default=UserRole.user, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # ── Relationships ─────────────────────────────────────────────────────────
    wallet = relationship("Wallet", back_populates="user", uselist=False)
    sent_transactions = relationship(
        "Transaction", foreign_keys="Transaction.sender_id", back_populates="sender"
    )
    received_transactions = relationship(
        "Transaction", foreign_keys="Transaction.receiver_id", back_populates="receiver"
    )
    login_attempts = relationship("LoginAttempt", back_populates="user")
    security_alerts = relationship("SecurityAlert", back_populates="user")
    otp_codes = relationship("OTPCode", back_populates="user")
    sessions = relationship("UserSession", back_populates="user")
