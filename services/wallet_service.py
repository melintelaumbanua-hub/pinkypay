"""
wallet_service.py — Business logic untuk operasi wallet:
top up, transfer antar user, cek saldo, dan riwayat transaksi.
Integrasi dengan XDR untuk deteksi anomali transaksi.
"""

import logging
from datetime import datetime
from decimal import Decimal
from typing import Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from models.wallet import Wallet
from models.transaction import Transaction, TransactionType, TransactionStatus
from models.user import User
from services import xdr_service

logger = logging.getLogger(__name__)


def get_wallet(user_id: int, db: Session) -> Wallet:
    """Ambil wallet user. Raise 404 jika tidak ditemukan."""
    wallet = db.query(Wallet).filter(Wallet.user_id == user_id).first()
    if not wallet:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Wallet tidak ditemukan")
    return wallet


def top_up(user_id: int, amount: Decimal, db: Session) -> Transaction:
    """
    Proses top up saldo wallet user.
    Receiver adalah user itu sendiri (tidak ada sender).
    Langsung sukses tanpa cek anomali (top up biasanya dari gateway eksternal).
    """
    wallet = get_wallet(user_id, db)

    # Buat record transaksi
    tx = Transaction(
        sender_id=None,
        receiver_id=user_id,
        type=TransactionType.topup,
        amount=amount,
        status=TransactionStatus.pending,
        note="Top up saldo",
    )
    db.add(tx)
    db.flush()  # dapat ID tanpa commit

    # Update saldo
    wallet.balance = Decimal(str(wallet.balance)) + amount
    wallet.updated_at = datetime.utcnow()
    tx.status = TransactionStatus.success

    db.commit()
    db.refresh(tx)
    logger.info(f"Top up berhasil: user {user_id}, amount {amount}")
    return tx


def transfer(
    sender_id: int,
    receiver_email: str,
    amount: Decimal,
    note: Optional[str],
    db: Session,
) -> Transaction:
    """
    Proses transfer saldo dari satu user ke user lain.

    Alur:
    1. Validasi receiver ada
    2. Cek anomali transaksi via XDR
    3. Jika anomali → tahan (held), kirim OTP
    4. Jika normal → potong saldo sender, tambah saldo receiver
    5. Catat transaksi

    Raise 400 jika saldo kurang atau receiver tidak valid.
    """
    # Validasi receiver (bisa email, phone, atau Wallet ID / user_id)
    receiver = None
    receiver_input = receiver_email.strip()
    
    if "@" in receiver_input:
        receiver = db.query(User).filter(User.email == receiver_input).first()
    else:
        clean_input = receiver_input.upper()
        if clean_input.startswith("PP-"):
            try:
                user_id = int(clean_input.replace("PP-", "").lstrip("0") or "0")
                receiver = db.query(User).filter(User.id == user_id).first()
            except ValueError:
                pass
        elif receiver_input.isdigit():
            # Cek jika id user
            try:
                user_id = int(receiver_input.lstrip("0") or "0")
                receiver = db.query(User).filter(User.id == user_id).first()
            except ValueError:
                pass
            # Cek jika phone number
            if not receiver:
                receiver = db.query(User).filter(User.phone == receiver_input).first()

    if not receiver:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Penerima tidak ditemukan. Pastikan Email, Phone, atau Wallet ID benar.")

    if receiver.id == sender_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Tidak bisa transfer ke diri sendiri")

    sender_wallet = get_wallet(sender_id, db)
    receiver_wallet = get_wallet(receiver.id, db)

    # Validasi saldo sender
    if Decimal(str(sender_wallet.balance)) < amount:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Saldo tidak mencukupi")

    # ── XDR: cek anomali transaksi ────────────────────────────────────────────
    is_anomaly = xdr_service.check_transaction_anomaly(sender_id, float(amount), db)

    # Buat record transaksi
    tx = Transaction(
        sender_id=sender_id,
        receiver_id=receiver.id,
        type=TransactionType.transfer,
        amount=amount,
        status=TransactionStatus.held if is_anomaly else TransactionStatus.pending,
        note=note,
    )
    db.add(tx)
    db.flush()

    if is_anomaly:
        # Transaksi ditahan — tidak proses saldo dulu, tunggu OTP
        db.commit()
        db.refresh(tx)
        logger.warning(f"Transfer user {sender_id} ditahan karena anomali: {amount}")
        return tx

    # Proses transfer normal
    sender_wallet.balance = Decimal(str(sender_wallet.balance)) - amount
    receiver_wallet.balance = Decimal(str(receiver_wallet.balance)) + amount
    sender_wallet.updated_at = datetime.utcnow()
    receiver_wallet.updated_at = datetime.utcnow()
    tx.status = TransactionStatus.success

    db.commit()
    db.refresh(tx)
    logger.info(f"Transfer berhasil: user {sender_id} → {receiver.id}, amount {amount}")
    return tx


def get_history(user_id: int, page: int, limit: int, db: Session) -> dict:
    """
    Ambil riwayat transaksi user (sebagai pengirim atau penerima).
    Mendukung pagination dengan page dan limit.
    """
    offset = (page - 1) * limit

    query = db.query(Transaction).filter(
        (Transaction.sender_id == user_id) | (Transaction.receiver_id == user_id)
    ).order_by(Transaction.created_at.desc())

    total = query.count()
    transactions = query.offset(offset).limit(limit).all()

    return {
        "page": page,
        "limit": limit,
        "total": total,
        "total_pages": (total + limit - 1) // limit,
        "transactions": transactions,
    }


def pay_for_service(user_id: int, amount: Decimal, note: str, db: Session) -> Transaction:
    """
    Proses pembayaran layanan/checkout.
    Kurangi saldo user dan catat transaksi sebagai tipe 'service'.
    """
    wallet = get_wallet(user_id, db)
    
    logger.info(f"pay_for_service: user={user_id}, amount={amount}, current_balance={wallet.balance}")

    # Validasi saldo
    if Decimal(str(wallet.balance)) < amount:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Saldo tidak mencukupi")

    # Kurangi saldo SEBELUM membuat transaksi
    old_balance = Decimal(str(wallet.balance))
    wallet.balance = old_balance - amount
    wallet.updated_at = datetime.utcnow()
    
    logger.info(f"pay_for_service: balance updated {old_balance} -> {wallet.balance}")

    # Buat record transaksi
    tx = Transaction(
        sender_id=user_id,
        receiver_id=user_id,  # receiver = sender untuk transaksi layanan
        type=TransactionType.service,
        amount=amount,
        status=TransactionStatus.success,
        note=note,
    )
    db.add(tx)

    try:
        db.commit()
        logger.info(f"pay_for_service: commit successful")
    except Exception as e:
        db.rollback()
        logger.error(f"pay_for_service: commit failed - {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Database error: {str(e)}")
    
    db.refresh(tx)
    
    # Verify balance was updated by querying fresh from database
    db.expire_all()  # Expire all cached objects
    wallet_check = db.query(Wallet).filter(Wallet.user_id == user_id).first()
    logger.info(f"pay_for_service: VERIFICATION - wallet.balance after commit={wallet_check.balance}")
    
    return tx
