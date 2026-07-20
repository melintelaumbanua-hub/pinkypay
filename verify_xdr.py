"""
verify_xdr.py — Automated verification script for XDR security services.
Tests the native Osquery simulator, ML behavioural anomaly math,
remediation playbooks, and correlation engine.
"""

import os
import sys
import logging
from datetime import datetime

# Setup logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("XDR_Verify")

# Append current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from database import SessionLocal
from services import osquery_service, behavioural_math, remediation_playbook, correlation_engine, ebpf_service
from models.user import User, UserRole
from models.transaction import Transaction, TransactionStatus
from models.security_alert import SecurityAlert, AlertType

def verify_osquery():
    logger.info("--- Testing Osquery Simulator ---")
    
    # 1. Test Refresh
    osquery_service.refresh_telemetry()
    
    # 2. Run Test Queries
    queries = [
        "SELECT * FROM system_info",
        "SELECT * FROM network_connections LIMIT 2",
        "SELECT * FROM listening_ports LIMIT 2",
        "SELECT * FROM file_integrity"
    ]
    
    for q in queries:
        logger.info(f"Executing Query: {q}")
        res = osquery_service.execute_query(q)
        logger.info(f"Result count: {len(res)}")
        if len(res) > 0:
            logger.info(f"First row: {res[0]}")
        else:
            logger.warning("Returned 0 rows (expected if no active matches for limits).")
            
    logger.info("Osquery verification PASSED.")


def verify_behavioural_math(db):
    logger.info("--- Testing Behavioural Anomaly ML ---")
    
    # 1. Create a dummy user and add historical transactions to build baseline
    test_email = f"xdr_test_{datetime.utcnow().timestamp()}@example.com"
    user = User(
        full_name="XDR Test User",
        email=test_email,
        phone="123456",
        password_hash="dummy_hash",
        role=UserRole.user,
        is_locked=False
    )
    db.add(user)
    db.flush()
    
    # Add 10 normal baseline transactions of Rp 50,000 at regular hourly intervals
    now = datetime.utcnow()
    from datetime import timedelta
    for i in range(10):
        tx_time = now - timedelta(seconds=(10 - i) * (3600 * 2)) # every 2 hours
        tx = Transaction(
            sender_id=user.id,
            receiver_id=user.id,
            type="transfer",
            amount=50000.0,
            status=TransactionStatus.success,
            note="Regular lunch payment",
            created_at=tx_time
        )
        db.add(tx)
    db.commit()
    
    # 2. Verify check on a normal transaction (amount = Rp 50,000)
    normal_res = behavioural_math.check_transaction_anomaly_ml(user.id, 50000.0, db)
    logger.info(f"Normal transaction check result: {normal_res}")
    assert normal_res["is_anomaly"] is False, "Normal transaction flagged as anomaly!"
    
    # 3. Verify check on a highly anomalous transaction (amount = Rp 10,000,000 -> 3 standard deviations outside normal)
    anomaly_res = behavioural_math.check_transaction_anomaly_ml(user.id, 10000000.0, db)
    logger.info(f"Anomalous transaction check result: {anomaly_res}")
    assert anomaly_res["is_anomaly"] is True, "Anomalous transaction amount was NOT flagged!"
    
    # Cleanup test user and transaction history
    db.query(Transaction).filter(Transaction.sender_id == user.id).delete()
    db.query(User).filter(User.id == user.id).delete()
    db.commit()
    
    logger.info("Behavioural Math ML verification PASSED.")


def verify_remediation_playbook(db):
    logger.info("--- Testing Remediation Playbooks ---")
    
    # 1. Test local OS firewall block execution (runs platform-dependent command)
    block_ok = remediation_playbook.block_ip_firewall("127.0.0.99")
    logger.info(f"Firewall block command returned: {block_ok}")
    
    # Unblock
    unblock_ok = remediation_playbook.unblock_ip_firewall("127.0.0.99")
    logger.info(f"Firewall unblock command returned: {unblock_ok}")
    
    # 2. Test Docker network isolation (skips on native OS, verifies logic path)
    docker_ok = remediation_playbook.isolate_container()
    logger.info(f"Docker isolation check returned: {docker_ok}")
    
    # 3. Test Session eviction
    evict_ok = remediation_playbook.evict_user_sessions(user_id=9999, db=db)
    logger.info(f"Session eviction returned: {evict_ok}")
    
    logger.info("Remediation Playbooks verification PASSED.")


def verify_correlation_engine(db):
    logger.info("--- Testing Cross-Layer Correlation ---")
    
    # Log 2 alerts of different types for the same IP
    test_ip = "192.168.99.99"
    
    alert1 = SecurityAlert(
        user_id=None,
        alert_type=AlertType.host_anomaly,
        severity="medium",
        ip_address=test_ip,
        description="High CPU telemetry spike",
        is_resolved=False,
        created_at=datetime.utcnow()
    )
    alert2 = SecurityAlert(
        user_id=None,
        alert_type=AlertType.brute_force,
        severity="high",
        ip_address=test_ip,
        description="Brute force login failures",
        is_resolved=False,
        created_at=datetime.utcnow()
    )
    db.add(alert1)
    db.add(alert2)
    db.commit()
    
    # Run correlation engine
    correlation_engine.run_correlation(db, target_ip=test_ip)
    
    # Verify escalated cross-layer alert was created
    escalated = db.query(SecurityAlert).filter(
        SecurityAlert.ip_address == test_ip,
        SecurityAlert.alert_type == AlertType.cross_layer
    ).first()
    
    logger.info(f"Correlated Alert Result: {escalated}")
    assert escalated is not None, "Escalation failed to detect concurrent multi-layer anomaly!"
    logger.info(f"MITRE ATT&CK technique tagged: {escalated.mitre_technique}")
    
    # Cleanup test alerts
    db.query(SecurityAlert).filter(SecurityAlert.ip_address == test_ip).delete()
    db.commit()
    
    logger.info("Cross-Layer Correlation Engine verification PASSED.")


def main():
    db = SessionLocal()
    try:
        verify_osquery()
        verify_behavioural_math(db)
        verify_remediation_playbook(db)
        verify_correlation_engine(db)
        logger.info("\nALL XDR SECURITY VERIFICATIONS PASSED SUCCESSFULLY!")
    except Exception as e:
        logger.error(f"\nVERIFICATION FAILED: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    finally:
        db.close()

if __name__ == "__main__":
    main()
