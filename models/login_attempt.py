"""
models/login_attempt.py — Log setiap percobaan login (sukses maupun gagal).
Digunakan oleh XDR untuk deteksi brute force.
"""

import enum
from datetime import datetime
from sqlalchemy import Column, Integer, String, Enum, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from database import Base


class AttemptStatus(str, enum.Enum):
    success = "success"
    failed = "failed"


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)   # null jika email tidak ditemukan
    email_attempt = Column(String(255), nullable=False)
    ip_address = Column(String(50), nullable=False)
    user_agent = Column(String(500), nullable=True)
    status = Column(Enum(AttemptStatus), nullable=False)
    attempted_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="login_attempts")
