"""
models/security_alert.py — Tabel untuk semua alert keamanan dari sistem XDR.
Mencakup MITRE ATT&CK technique ID untuk klasifikasi ancaman.
"""

import enum
from datetime import datetime
from sqlalchemy import Column, Integer, String, Enum, DateTime, ForeignKey, Boolean, Text
from sqlalchemy.orm import relationship
from database import Base


class AlertType(str, enum.Enum):
    brute_force = "brute_force"
    anomaly_login = "anomaly_login"
    anomaly_transaction = "anomaly_transaction"
    ddos = "ddos"
    host_anomaly = "host_anomaly"
    cross_layer = "cross_layer"


class AlertSeverity(str, enum.Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    alert_type = Column(Enum(AlertType), nullable=False)
    severity = Column(Enum(AlertSeverity), nullable=False)
    ip_address = Column(String(50), nullable=True)
    description = Column(Text, nullable=True)
    mitre_technique = Column(String(20), nullable=True)   # contoh: T1110, T1078
    is_resolved = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="security_alerts")
