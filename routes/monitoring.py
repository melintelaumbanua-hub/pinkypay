"""
routes/monitoring.py — Endpoint monitoring kondisi host server:
  GET /api/monitoring/host
  GET /api/monitoring/metrics-history
"""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from database import get_db
from models.user import User
from models.host_metric import HostMetric
from services import auth_service

router = APIRouter(prefix="/api/monitoring", tags=["Monitoring"])


def ok(data=None, message="OK") -> dict:
    return {"success": True, "data": data, "message": message}


# ── GET /api/monitoring/host ──────────────────────────────────────────────────

@router.get("/host")
def get_host_status(
    db: Session = Depends(get_db),
    _: User = Depends(auth_service.require_admin),
):
    """
    Ambil snapshot kondisi server terbaru (CPU, RAM, koneksi, port).
    Membutuhkan role admin.
    """
    latest = db.query(HostMetric).order_by(HostMetric.recorded_at.desc()).first()

    if not latest:
        return ok(data=None, message="Belum ada data metrik")

    return ok(
        data={
            "cpu_percent": latest.cpu_percent,
            "ram_percent": latest.ram_percent,
            "active_connections": latest.active_connections,
            "open_ports": latest.open_ports,
            "recorded_at": latest.recorded_at.isoformat(),
        },
        message="Data host berhasil diambil",
    )


# ── GET /api/monitoring/metrics-history ──────────────────────────────────────

@router.get("/metrics-history")
def get_metrics_history(
    limit: int = Query(60, ge=1, le=1440, description="Jumlah data (max 1440 = 24 jam)"),
    db: Session = Depends(get_db),
    _: User = Depends(auth_service.require_admin),
):
    """
    Histori metrik kondisi server untuk analisis trend.
    Default 60 snapshot terakhir (~1 jam jika interval 60 detik).
    """
    metrics = (
        db.query(HostMetric)
        .order_by(HostMetric.recorded_at.desc())
        .limit(limit)
        .all()
    )

    # Kembalikan dalam urutan kronologis (oldest → newest)
    metrics.reverse()

    return ok(
        data=[
            {
                "id": m.id,
                "cpu_percent": m.cpu_percent,
                "ram_percent": m.ram_percent,
                "active_connections": m.active_connections,
                "open_ports": m.open_ports,
                "recorded_at": m.recorded_at.isoformat(),
            }
            for m in metrics
        ],
        message=f"{len(metrics)} snapshot metrik berhasil diambil",
    )
