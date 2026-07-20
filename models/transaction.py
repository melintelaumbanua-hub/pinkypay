"""
models/transaction.py — Model tabel `transactions`.
Mendukung tipe topup (tanpa sender), transfer (antar user), dan withdraw.
Status 'held' digunakan saat anomali transaksi terdeteksi dan menunggu OTP.
"""

import enum
from datetime import datetime
from sqlalchemy import Column, Integer, String, DECIMAL, Enum, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from database import Base


class TransactionType(str, enum.Enum):
    topup = "topup"
    transfer = "transfer"
    withdraw = "withdraw"
    service = "service"  # pembayaran layanan/checkout


class TransactionStatus(str, enum.Enum):
    pending = "pending"
    success = "success"
    held = "held"       # ditahan karena anomali, menunggu verifikasi OTP
    failed = "failed"


class Transaction(Base):
    __tablename__ = "transactions"

    id = Column(Integer, primary_key=True, index=True)
    sender_id = Column(Integer, ForeignKey("users.id"), nullable=True)   # null untuk topup
    receiver_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    type = Column(Enum(TransactionType), nullable=False)
    amount = Column(DECIMAL(15, 2), nullable=False)
    status = Column(Enum(TransactionStatus), default=TransactionStatus.pending)
    note = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    sender = relationship("User", foreign_keys=[sender_id], back_populates="sent_transactions")
    receiver = relationship("User", foreign_keys=[receiver_id], back_populates="received_transactions")
