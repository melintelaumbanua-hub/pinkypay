"""
host_monitor_service.py — Background service untuk monitoring kondisi host server.
Menggunakan psutil untuk ambil CPU%, RAM%, koneksi aktif, dan port terbuka.
Menyimpan snapshot ke tabel host_metrics setiap 60 detik.
Memicu security alert jika CPU atau RAM melebihi threshold.
"""

import asyncio
import logging
import psutil
from datetime import datetime

from database import SessionLocal
from models.host_metric import HostMetric
from models.security_alert import SecurityAlert, AlertType, AlertSeverity
from config import settings
from services import correlation_engine

logger = logging.getLogger(__name__)


def collect_metrics() -> dict:
    """
    Kumpulkan metrik sistem saat ini menggunakan psutil.
    Return dict dengan cpu_percent, ram_percent, active_connections, open_ports.
    """
    cpu = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory().percent

    # Hitung koneksi aktif (ESTABLISHED)
    try:
        connections = psutil.net_connections(kind="inet")
        active_conn = sum(1 for c in connections if c.status == "ESTABLISHED")
    except (psutil.AccessDenied, PermissionError):
        active_conn = 0

    # Ambil port yang sedang LISTEN
    try:
        open_ports = list({
            c.laddr.port
            for c in psutil.net_connections(kind="inet")
            if c.status == "LISTEN" and c.laddr
        })
        open_ports.sort()
    except (psutil.AccessDenied, PermissionError):
        open_ports = []

    return {
        "cpu_percent": cpu,
        "ram_percent": ram,
        "active_connections": active_conn,
        "open_ports": open_ports,
    }


def save_metrics(metrics: dict):
    """
    Simpan snapshot metrik ke database dan cek threshold untuk alert.
    Membuka koneksi DB sendiri karena ini background task (bukan request context).
    """
    db = SessionLocal()
    try:
        # Simpan snapshot
        record = HostMetric(
            cpu_percent=metrics["cpu_percent"],
            ram_percent=metrics["ram_percent"],
            active_connections=metrics["active_connections"],
            open_ports=metrics["open_ports"],
            recorded_at=datetime.utcnow(),
        )
        db.add(record)
        db.commit()

        # Cek threshold CPU
        if metrics["cpu_percent"] > settings.HOST_CPU_THRESHOLD:
            alert = SecurityAlert(
                user_id=None,
                alert_type=AlertType.host_anomaly,
                severity=AlertSeverity.high,
                ip_address=None,
                description=(
                    f"CPU usage tinggi: {metrics['cpu_percent']:.1f}% "
                    f"(threshold: {settings.HOST_CPU_THRESHOLD}%)"
                ),
                mitre_technique=None,
                is_resolved=False,
            )
            db.add(alert)
            db.commit()
            logger.warning(f"[XDR] HOST ANOMALY — CPU: {metrics['cpu_percent']:.1f}%")

        # Cek threshold RAM
        if metrics["ram_percent"] > settings.HOST_RAM_THRESHOLD:
            alert = SecurityAlert(
                user_id=None,
                alert_type=AlertType.host_anomaly,
                severity=AlertSeverity.high,
                ip_address=None,
                description=(
                    f"RAM usage tinggi: {metrics['ram_percent']:.1f}% "
                    f"(threshold: {settings.HOST_RAM_THRESHOLD}%)"
                ),
                mitre_technique=None,
                is_resolved=False,
            )
            db.add(alert)
            db.commit()
            logger.warning(f"[XDR] HOST ANOMALY — RAM: {metrics['ram_percent']:.1f}%")

        # Run correlation engine after updating metrics
        correlation_engine.run_correlation(db)

    except Exception as e:
        logger.error(f"Gagal simpan host metrics: {e}")
        db.rollback()
    finally:
        db.close()


async def start_host_monitor():
    """
    Async loop yang berjalan sebagai background task FastAPI.
    Mengumpulkan dan menyimpan metrik setiap HOST_MONITOR_INTERVAL detik.
    Dipanggil dari main.py saat startup dengan asyncio.create_task().
    """
    logger.info(f"Host monitor dimulai — interval {settings.HOST_MONITOR_INTERVAL}s")
    while True:
        try:
            metrics = collect_metrics()
            save_metrics(metrics)
            logger.debug(
                f"[Host] CPU={metrics['cpu_percent']:.1f}% "
                f"RAM={metrics['ram_percent']:.1f}% "
                f"Conns={metrics['active_connections']}"
            )
        except Exception as e:
            logger.error(f"Host monitor error: {e}")

        await asyncio.sleep(settings.HOST_MONITOR_INTERVAL)
