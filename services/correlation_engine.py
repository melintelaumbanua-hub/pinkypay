"""
correlation_engine.py — Cross-Layer Security Correlation Engine.
Correlates security telemetry from host, network, and application layers.
Triggers remediation playbooks upon detecting concurrent multi-layer anomalies.
"""

import logging
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from models.security_alert import SecurityAlert, AlertType, AlertSeverity
from models.blocked_ip import BlockedIP, BlockedBy
from services import remediation_playbook, ebpf_service, notification_service

logger = logging.getLogger(__name__)

# Window to correlate events (5 minutes)
CORRELATION_WINDOW_MINUTES = 5

def run_correlation(db: Session, target_ip: str = None, target_user_id: int = None):
    """
    Run correlation queries over the security_alerts table.
    Checks if multiple distinct alert types occurred for the same IP or User
    within the last 5 minutes.
    """
    time_threshold = datetime.utcnow() - timedelta(minutes=CORRELATION_WINDOW_MINUTES)
    
    # 1. Correlate by IP
    if target_ip and target_ip != "unknown":
        alerts = (
            db.query(SecurityAlert)
            .filter(
                SecurityAlert.ip_address == target_ip,
                SecurityAlert.created_at >= time_threshold,
                SecurityAlert.alert_type != AlertType.cross_layer
            )
            .all()
        )
        
        unique_types = {a.alert_type for a in alerts}
        
        # If 2+ layers trigger anomalies from same IP (e.g. brute_force + host_anomaly)
        if len(unique_types) >= 2:
            trigger_cross_layer_remediation(db, ip=target_ip, user_id=None, details=f"IP {target_ip} triggered multiple anomalies: {list(unique_types)}")

    # 2. Correlate by User ID
    if target_user_id:
        alerts = (
            db.query(SecurityAlert)
            .filter(
                SecurityAlert.user_id == target_user_id,
                SecurityAlert.created_at >= time_threshold,
                SecurityAlert.alert_type != AlertType.cross_layer
            )
            .all()
        )
        
        unique_types = {a.alert_type for a in alerts}
        
        # If 2+ layers trigger anomalies for the same user account (e.g. login_anomaly + transaction_anomaly)
        if len(unique_types) >= 2:
            # Find last IP associated with these alerts
            last_ip = next((a.ip_address for a in reversed(alerts) if a.ip_address), None)
            trigger_cross_layer_remediation(db, ip=last_ip, user_id=target_user_id, details=f"User ID {target_user_id} triggered multiple anomalies: {list(unique_types)}")


def trigger_cross_layer_remediation(db: Session, ip: str = None, user_id: int = None, details: str = ""):
    """
    Execute high-confidence automated remediation playbooks.
    Isolates container, drops IP in firewall & kernel, locks user account.
    """
    # Check if a correlation alert was already logged recently to avoid duplication
    recent_correlation = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.alert_type == AlertType.cross_layer,
            SecurityAlert.created_at >= datetime.utcnow() - timedelta(minutes=CORRELATION_WINDOW_MINUTES)
        )
    )
    if ip:
        recent_correlation = recent_correlation.filter(SecurityAlert.ip_address == ip)
    if user_id:
        recent_correlation = recent_correlation.filter(SecurityAlert.user_id == user_id)
        
    if recent_correlation.first():
        return # Already correlated and mitigated

    # Log the escalated cross-layer alert to MITRE ATT&CK Matrix
    alert = SecurityAlert(
        user_id=user_id,
        alert_type=AlertType.cross_layer,
        severity=AlertSeverity.critical,
        ip_address=ip,
        description=f"CRITICAL: Cross-Layer threat correlation escalated! Details: {details}",
        mitre_technique="T1048",  # Exfiltration / Payload Mutation
        is_resolved=False,
        created_at=datetime.utcnow()
    )
    db.add(alert)
    db.commit()
    
    logger.critical(f"[XDR CORRELATION ENGINE] Multi-layer threat detected! Initiating automated remediation playbooks.")

    # Playbook 1: Block IP at local OS firewall
    if ip and ip != "unknown":
        remediation_playbook.block_ip_firewall(ip)
        
        # Register in eBPF XDP_DROP map inside Linux kernel stack
        ebpf_service.register_blocked_ip(ip)
        
        # Block IP in application database
        existing_block = db.query(BlockedIP).filter(BlockedIP.ip_address == ip).first()
        if not existing_block:
            block = BlockedIP(
                ip_address=ip,
                reason=f"Auto-blocked by XDR Cross-Layer Correlation: {details}",
                blocked_by=BlockedBy.system,
                blocked_at=datetime.utcnow()
            )
            db.add(block)
            db.commit()
            
    # Playbook 2: Lock User Account & Evict Sessions
    if user_id:
        remediation_playbook.evict_user_sessions(user_id, db)
        
    # Playbook 3: Isolate Container (Docker Bridge disconnect)
    remediation_playbook.isolate_container()

    # Playbook 4: Notify administrator
    notification_service.send_admin_alert(
        subject="CRITICAL: VaultPay Cross-Layer Defense Remediation Triggered",
        body=(
            f"Multi-layer attacks detected.\n"
            f"Target Details: IP={ip or 'N/A'}, UserID={user_id or 'N/A'}\n"
            f"Trigger details: {details}\n"
            f"Automated mitigations executed:\n"
            f"1. IP blocked in local OS firewall (iptables/netsh).\n"
            f"2. IP registered in eBPF XDP_DROP kernel map.\n"
            f"3. User session evicted & account locked.\n"
            f"4. Container isolated from bridge network (if dockerized).\n"
        )
    )
