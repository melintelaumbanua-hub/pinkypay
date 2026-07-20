"""
routes/admin.py — Endpoint khusus admin (role = 'admin'):
  GET  /api/admin/dashboard
  GET  /api/admin/alerts
  POST /api/admin/block-ip
  POST /api/admin/unblock-ip
  POST /api/admin/unlock-account/{user_id}
  GET  /api/admin/login-attempts
"""

from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from database import get_db
from models.user import User
from models.transaction import Transaction
from models.security_alert import SecurityAlert, AlertSeverity
from models.blocked_ip import BlockedIP, BlockedBy
from models.login_attempt import LoginAttempt
from schemas.alert import BlockIPRequest, UnblockIPRequest, OsqueryRequest, RemediationTriggerRequest
from services import auth_service, xdr_service, osquery_service, remediation_playbook, ebpf_service

router = APIRouter(prefix="/api/admin", tags=["Admin"])


def ok(data=None, message="OK") -> dict:
    return {"success": True, "data": data, "message": message}


# ── GET /api/admin/dashboard ──────────────────────────────────────────────────

@router.get("/dashboard")
def dashboard(
    db: Session = Depends(get_db),
    _: User = Depends(auth_service.require_admin),
):
    """
    Statistik ringkasan untuk dashboard admin:
    total user aktif, transaksi, alert, IP terblokir, akun terkunci.
    """
    total_users = db.query(User).filter(User.is_active == True).count()
    total_transactions = db.query(Transaction).count()
    total_alerts = db.query(SecurityAlert).filter(SecurityAlert.is_resolved == False).count()
    locked_accounts = db.query(User).filter(User.is_locked == True).count()

    # IP yang masih aktif diblokir (belum expired)
    now = datetime.utcnow()
    blocked_ips = (
        db.query(BlockedIP)
        .filter((BlockedIP.expires_at == None) | (BlockedIP.expires_at > now))
        .all()
    )

    return ok(
        data={
            "total_active_users": total_users,
            "total_transactions": total_transactions,
            "unresolved_alerts": total_alerts,
            "locked_accounts": locked_accounts,
            "blocked_ips": [
                {
                    "ip": b.ip_address,
                    "reason": b.reason,
                    "blocked_by": b.blocked_by,
                    "blocked_at": b.blocked_at.isoformat(),
                    "expires_at": b.expires_at.isoformat() if b.expires_at else "permanent",
                }
                for b in blocked_ips
            ],
        },
        message="Dashboard berhasil diambil",
    )


# ── GET /api/admin/alerts ─────────────────────────────────────────────────────

@router.get("/alerts")
def get_alerts(
    severity: Optional[str] = Query(None, description="Filter: low/medium/high/critical"),
    resolved: bool = Query(False),
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(auth_service.require_admin),
):
    """
    Daftar semua security alert dengan filter opsional berdasarkan severity.
    """
    query = db.query(SecurityAlert).filter(SecurityAlert.is_resolved == resolved)

    if severity:
        try:
            sev = AlertSeverity(severity)
            query = query.filter(SecurityAlert.severity == sev)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Severity tidak valid: {severity}",
            )

    total = query.count()
    alerts = query.order_by(SecurityAlert.created_at.desc()).offset((page - 1) * limit).limit(limit).all()

    return ok(
        data={
            "page": page,
            "total": total,
            "alerts": [
                {
                    "id": a.id,
                    "user_id": a.user_id,
                    "alert_type": a.alert_type,
                    "severity": a.severity,
                    "ip_address": a.ip_address,
                    "description": a.description,
                    "mitre_technique": a.mitre_technique,
                    "is_resolved": a.is_resolved,
                    "created_at": a.created_at.isoformat(),
                }
                for a in alerts
            ],
        },
        message="Alert berhasil diambil",
    )


# ── POST /api/admin/block-ip ──────────────────────────────────────────────────

@router.post("/block-ip")
def block_ip(
    payload: BlockIPRequest,
    db: Session = Depends(get_db),
    _: User = Depends(auth_service.require_admin),
):
    """
    Blokir IP secara manual oleh admin.
    Jika expires_at tidak diisi, blokir bersifat permanen.
    """
    block = xdr_service.block_ip(
        ip=payload.ip_address,
        reason=payload.reason or "Diblokir manual oleh admin",
        db=db,
        expires_at=payload.expires_at,
        blocked_by=BlockedBy.admin,
    )
    return ok(
        data={"ip": block.ip_address, "blocked_at": block.blocked_at.isoformat()},
        message=f"IP {payload.ip_address} berhasil diblokir",
    )


# ── POST /api/admin/unblock-ip ────────────────────────────────────────────────

@router.post("/unblock-ip")
def unblock_ip(
    payload: UnblockIPRequest,
    db: Session = Depends(get_db),
    _: User = Depends(auth_service.require_admin),
):
    """
    Hapus blokir IP yang sebelumnya diblokir.
    """
    success = xdr_service.unblock_ip(payload.ip_address, db)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"IP {payload.ip_address} tidak ditemukan di daftar blokir",
        )
    return ok(message=f"IP {payload.ip_address} berhasil di-unblokir")


# ── POST /api/admin/unlock-account/{user_id} ─────────────────────────────────

@router.post("/unlock-account/{user_id}")
def unlock_account(
    user_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(auth_service.require_admin),
):
    """
    Buka kunci akun user yang dikunci oleh sistem XDR.
    """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User tidak ditemukan")

    if not user.is_locked:
        return ok(message=f"Akun {user.email} tidak dalam kondisi terkunci")

    user.is_locked = False
    db.commit()
    return ok(
        data={"user_id": user.id, "email": user.email},
        message=f"Akun {user.email} berhasil dibuka kuncinya",
    )


# ── GET /api/admin/login-attempts ───────────────────────────────────────────

@router.get("/login-attempts")
def login_attempts(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    email: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    _: User = Depends(auth_service.require_admin),
):
    """
    Log semua percobaan login dengan filter opsional berdasarkan email atau IP.
    """
    query = db.query(LoginAttempt)
    if email:
        query = query.filter(LoginAttempt.email_attempt.contains(email))
    if ip:
        query = query.filter(LoginAttempt.ip_address == ip)

    total = query.count()
    attempts = query.order_by(LoginAttempt.attempted_at.desc()).offset((page - 1) * limit).limit(limit).all()

    return ok(
        data={
            "page": page,
            "total": total,
            "attempts": [
                {
                    "id": a.id,
                    "user_id": a.user_id,
                    "email_attempt": a.email_attempt,
                    "ip_address": a.ip_address,
                    "user_agent": a.user_agent,
                    "status": a.status,
                    "attempted_at": a.attempted_at.isoformat(),
                }
                for a in attempts
            ],
        },
        message="Log login berhasil diambil",
    )


# ── GET /api/admin/transactions ──────────────────────────────────────────────

@router.get("/transactions")
def admin_transactions(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    status_filter: Optional[str] = Query(None, alias="status"),
    type_filter: Optional[str] = Query(None, alias="type"),
    search: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    _: User = Depends(auth_service.require_admin),
):
    """
    Riwayat semua transaksi untuk admin dengan filter dan pencarian.
    """
    from models.transaction import TransactionType, TransactionStatus
    
    query = db.query(Transaction)
    
    # Filter by status
    if status_filter:
        try:
            query = query.filter(Transaction.status == TransactionStatus(status_filter))
        except ValueError:
            pass
    
    # Filter by type
    if type_filter:
        try:
            query = query.filter(Transaction.type == TransactionType(type_filter))
        except ValueError:
            pass
    
    # Search by note or ID
    if search:
        query = query.filter(
            (Transaction.note.contains(search)) | (Transaction.id.cast(db.bind.dialect.identifier_preparer).contains(search))
        )
    
    total = query.count()
    transactions = query.order_by(Transaction.created_at.desc()).offset((page - 1) * limit).limit(limit).all()
    
    # Get user info for sender/receiver
    txs = []
    for tx in transactions:
        sender = db.query(User).filter(User.id == tx.sender_id).first() if tx.sender_id else None
        receiver = db.query(User).filter(User.id == tx.receiver_id).first() if tx.receiver_id else None
        txs.append({
            "id": tx.id,
            "type": tx.type.value if hasattr(tx.type, 'value') else str(tx.type),
            "amount": float(tx.amount),
            "status": tx.status.value if hasattr(tx.status, 'value') else str(tx.status),
            "note": tx.note,
            "sender_email": sender.email if sender else None,
            "receiver_email": receiver.email if receiver else None,
            "created_at": tx.created_at.isoformat() if tx.created_at else None,
        })
    
    return ok(
        data={
            "page": page,
            "limit": limit,
            "total": total,
            "total_pages": (total + limit - 1) // limit,
            "transactions": txs,
        },
        message="Riwayat transaksi berhasil diambil",
    )


# ── POST /api/admin/osquery ───────────────────────────────────────────────────

@router.post("/osquery")
def run_osquery_sql(
    payload: OsqueryRequest,
    _: User = Depends(auth_service.require_admin),
):
    """
    Eksekusi query SQL terhadap sistem internal Osquery.
    Hanya mengizinkan query SELECT.
    """
    try:
        results = osquery_service.execute_query(payload.query)
        return ok(data=results, message="Query SQL berhasil dieksekusi")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Database error: {str(e)}")


# ── POST /api/admin/remediation/trigger ───────────────────────────────────────

@router.post("/remediation/trigger")
def trigger_remediation_manually(
    payload: RemediationTriggerRequest,
    db: Session = Depends(get_db),
    _: User = Depends(auth_service.require_admin),
):
    """
    Memicu remediation playbook secara manual oleh Administrator.
    """
    success = False
    action = payload.action
    
    if action == "block_firewall":
        if not payload.ip:
            raise HTTPException(status_code=400, detail="IP address wajib diisi untuk block firewall")
        success = remediation_playbook.block_ip_firewall(payload.ip)
        ebpf_service.register_blocked_ip(payload.ip)
    elif action == "unblock_firewall":
        if not payload.ip:
            raise HTTPException(status_code=400, detail="IP address wajib diisi untuk unblock firewall")
        success = remediation_playbook.unblock_ip_firewall(payload.ip)
        ebpf_service.unregister_blocked_ip(payload.ip)
    elif action == "isolate_container":
        success = remediation_playbook.isolate_container()
    elif action == "evict_sessions":
        if not payload.user_id:
            raise HTTPException(status_code=400, detail="User ID wajib diisi untuk evict sessions")
        success = remediation_playbook.evict_user_sessions(payload.user_id, db)
    else:
        raise HTTPException(status_code=400, detail=f"Aksi remediation tidak valid: {action}")
        
    if success:
        return ok(message=f"Playbook {action} berhasil dijalankan")
    else:
        return ok(message=f"Playbook {action} dijalankan dengan status warning / bypass")


# ── GET /api/admin/ebpf/stats ─────────────────────────────────────────────────

@router.get("/ebpf/stats")
def get_ebpf_active_defence_stats(
    _: User = Depends(auth_service.require_admin),
):
    """
    Ambil statistik dropping packet XDP_DROP eBPF.
    """
    stats = ebpf_service.get_drop_stats()
    return ok(data=stats, message="Statistik dropping eBPF berhasil diambil")

