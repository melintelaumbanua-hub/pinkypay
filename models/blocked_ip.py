"""
models/blocked_ip.py — Daftar IP yang diblokir, baik oleh sistem (XDR) maupun admin.
expires_at = None berarti blokir permanen.
"""

import enum
from datetime import datetime
from sqlalchemy import Column, Integer, String, Enum, DateTime, Text
from database import Base


class BlockedBy(str, enum.Enum):
    system = "system"
    admin = "admin"


class BlockedIP(Base):
    __tablename__ = "blocked_ips"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(50), unique=True, index=True, nullable=False)
    reason = Column(Text, nullable=True)
    blocked_by = Column(Enum(BlockedBy), nullable=False, default=BlockedBy.system)
    blocked_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=True)   # None = permanent
