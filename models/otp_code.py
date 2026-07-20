"""
models/otp_code.py — Kode OTP 6 digit untuk berbagai keperluan verifikasi.
Otomatis expired setelah 5 menit (dikontrol dari services).
"""

import enum
from datetime import datetime
from sqlalchemy import Column, Integer, String, Enum, DateTime, ForeignKey, Boolean
from sqlalchemy.orm import relationship
from database import Base


class OTPPurpose(str, enum.Enum):
    login_verify = "login_verify"
    account_recovery = "account_recovery"
    transaction_verify = "transaction_verify"


class OTPCode(Base):
    __tablename__ = "otp_codes"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    code = Column(String(6), nullable=False)
    purpose = Column(Enum(OTPPurpose), nullable=False)
    is_used = Column(Boolean, default=False)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="otp_codes")
