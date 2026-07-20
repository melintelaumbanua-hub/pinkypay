"""
routes/wallet.py — Endpoint operasi wallet:
  GET  /api/wallet/balance
  POST /api/wallet/topup
  POST /api/wallet/transfer
  GET  /api/wallet/history
"""

from decimal import Decimal
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from database import get_db
from models.user import User
from schemas.wallet import TopUpRequest, TransferRequest, ServicePaymentRequest
from services import auth_service, wallet_service

router = APIRouter(prefix="/api/wallet", tags=["Wallet"])


def ok(data=None, message="OK") -> dict:
    return {"success": True, "data": data, "message": message}


# ── GET /api/wallet/balance ───────────────────────────────────────────────────

@router.get("/balance")
def get_balance(
    db: Session = Depends(get_db),
    current_user: User = Depends(auth_service.get_current_user),
):
    """
    Cek saldo wallet user yang sedang login.
    Membutuhkan JWT token yang valid.
    """
    w = wallet_service.get_wallet(current_user.id, db)
    return ok(
        data={
            "balance": float(w.balance),
            "updated_at": w.updated_at.isoformat() if w.updated_at else None,
        },
        message="Saldo berhasil diambil",
    )


# ── POST /api/wallet/topup ────────────────────────────────────────────────────

@router.post("/topup")
def topup(
    payload: TopUpRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(auth_service.get_current_user),
):
    """
    Tambah saldo wallet user.
    Amount harus positif. Langsung sukses (simulasi gateway top up).
    """
    tx = wallet_service.top_up(current_user.id, payload.amount, db)
    return ok(
        data={
            "transaction_id": tx.id,
            "amount": float(tx.amount),
            "status": tx.status,
        },
        message=f"Top up Rp {float(payload.amount):,.0f} berhasil",
    )


# ── POST /api/wallet/transfer ─────────────────────────────────────────────────

@router.post("/transfer")
def transfer(
    payload: TransferRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(auth_service.get_current_user),
):
    """
    Transfer saldo ke user lain berdasarkan email penerima.
    XDR akan memeriksa anomali — jika terdeteksi, transaksi ditahan (held)
    dan OTP dikirim ke user untuk verifikasi.
    """
    tx = wallet_service.transfer(
        sender_id=current_user.id,
        receiver_email=payload.receiver_email,
        amount=payload.amount,
        note=payload.note,
        db=db,
    )

    if tx.status == "held":
        return ok(
            data={"transaction_id": tx.id, "status": "held"},
            message="Transaksi ditahan: terdeteksi anomali. Cek email Anda untuk kode OTP verifikasi.",
        )

    return ok(
        data={
            "transaction_id": tx.id,
            "amount": float(tx.amount),
            "status": tx.status,
            "receiver": payload.receiver_email,
        },
        message=f"Transfer Rp {float(payload.amount):,.0f} ke {payload.receiver_email} berhasil",
    )


# ── GET /api/wallet/history ───────────────────────────────────────────────────

@router.get("/history")
def history(
    page: int = Query(1, ge=1),
    limit: int = Query(10, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(auth_service.get_current_user),
):
    """
    Riwayat transaksi user dengan pagination.
    Mencakup transaksi sebagai pengirim maupun penerima.
    """
    result = wallet_service.get_history(current_user.id, page, limit, db)

    txs = [
        {
            "id": tx.id,
            "type": tx.type,
            "amount": float(tx.amount),
            "status": tx.status,
            "note": tx.note,
            "sender_id": tx.sender_id,
            "receiver_id": tx.receiver_id,
            "created_at": tx.created_at.isoformat(),
        }
        for tx in result["transactions"]
    ]

    return ok(
        data={
            "page": result["page"],
            "limit": result["limit"],
            "total": result["total"],
            "total_pages": result["total_pages"],
            "transactions": txs,
        },
        message="Riwayat transaksi berhasil diambil",
    )


# ── POST /api/wallet/pay ─────────────────────────────────────────────────────

@router.post("/pay")
def pay_for_service(
    payload: ServicePaymentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(auth_service.get_current_user),
):
    """
    Bayar layanan/checkout. Kurangi saldo dan catat transaksi.
    """
    tx = wallet_service.pay_for_service(
        user_id=current_user.id,
        amount=payload.amount,
        note=payload.note or "Pembayaran layanan",
        db=db,
    )
    return ok(
        data={
            "transaction_id": tx.id,
            "amount": float(tx.amount),
            "status": tx.status,
        },
        message=f"Pembayaran Rp {float(payload.amount):,.0f} berhasil",
    )
