"""
models/host_metric.py — Snapshot kondisi server (CPU, RAM, koneksi aktif, port terbuka).
Diisi otomatis oleh background task host_monitor_service setiap 60 detik.
"""

from datetime import datetime
from sqlalchemy import Column, Integer, Float, DateTime, JSON
from database import Base


class HostMetric(Base):
    __tablename__ = "host_metrics"

    id = Column(Integer, primary_key=True, index=True)
    cpu_percent = Column(Float, nullable=False)
    ram_percent = Column(Float, nullable=False)
    active_connections = Column(Integer, default=0)
    open_ports = Column(JSON, nullable=True)    # list of port numbers
    recorded_at = Column(DateTime, default=datetime.utcnow)
