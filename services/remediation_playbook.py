"""
remediation_playbook.py — Automated Incident Remediation Playbooks.
Contains scripted hooks to block IPs via local firewalls (netsh/iptables),
disconnect compromised containers from the docker network, and evict user sessions.
"""

import os
import platform
import subprocess
import logging
from sqlalchemy.orm import Session
from models.user_session import UserSession
from models.user import User

logger = logging.getLogger(__name__)

def block_ip_firewall(ip: str) -> bool:
    """
    Scripted hook to block an IP address using the local OS firewall.
    Requires administrative/sudo permissions in production.
    """
    system = platform.system()
    success = False
    cmd = []
    
    if system == "Windows":
        # Check if the rule already exists to avoid duplication
        cmd_check = ["netsh", "advfirewall", "firewall", "show", "rule", f"name=VaultPay_Block_{ip}"]
        res = subprocess.run(cmd_check, capture_output=True, text=True)
        if "no rules match" in res.stdout.lower() or res.returncode != 0:
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name=VaultPay_Block_{ip}", "dir=in", "action=block",
                f"remoteip={ip}"
            ]
        else:
            logger.info(f"[Playbook] Firewall rule already exists for IP: {ip}")
            return True
    elif system == "Linux":
        cmd = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
    else:
        logger.warning(f"[Playbook] Firewall blocking not supported on OS: {system}")
        return False
        
    try:
        logger.info(f"[Playbook] Executing firewall block rule for IP {ip}: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        logger.info(f"[Playbook] Firewall command result: stdout={result.stdout.strip()} stderr={result.stderr.strip()}")
        success = True
    except subprocess.CalledProcessError as e:
        logger.error(f"[Playbook] Failed to execute firewall command: {e.stderr.strip()}")
        logger.info("[Playbook] Fallback: system will block the IP at the application layer via BlockedIP model.")
    except Exception as e:
        logger.error(f"[Playbook] Error executing firewall hook: {e}")
        
    return success


def unblock_ip_firewall(ip: str) -> bool:
    """
    Scripted hook to remove firewall blocks.
    """
    system = platform.system()
    success = False
    cmd = []
    
    if system == "Windows":
        cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name=VaultPay_Block_{ip}"]
    elif system == "Linux":
        cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
    else:
        return False
        
    try:
        logger.info(f"[Playbook] Executing firewall unblock rule for IP {ip}: {' '.join(cmd)}")
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        success = True
    except subprocess.CalledProcessError as e:
        logger.error(f"[Playbook] Failed to execute firewall remove command: {e.stderr.strip()}")
    except Exception as e:
        logger.error(f"[Playbook] Error removing firewall hook: {e}")
        
    return success


def isolate_container() -> bool:
    """
    Scripted hook to isolate a compromised container.
    Detects if running inside Docker and disconnects itself from the bridge network.
    """
    # Check if running in Docker container
    is_docker = False
    if os.path.exists("/.dockerenv"):
        is_docker = True
    else:
        try:
            with open("/proc/1/cgroup", "rt") as f:
                if "docker" in f.read() or "containerd" in f.read():
                    is_docker = True
        except Exception:
            pass
            
    if not is_docker:
        logger.info("[Playbook] Host is running natively. Docker network isolation hook skipped.")
        return False
        
    try:
        # Get container hostname (which acts as the container ID/name)
        hostname = platform.node()
        logger.warning(f"[Playbook] COMPROMISE DETECTED! Isolating Docker Container: {hostname}")
        
        # Disconnect container from the default network
        cmd = ["docker", "network", "disconnect", "bridge", hostname]
        subprocess.run(cmd, capture_output=True, check=True)
        logger.info(f"[Playbook] Container {hostname} disconnected from bridge network successfully.")
        return True
    except Exception as e:
        logger.error(f"[Playbook] Container isolation command failed: {e}")
        return False


def evict_user_sessions(user_id: int, db: Session) -> bool:
    """
    Forcefully terminate all active login sessions and lock user account.
    """
    try:
        # Lock user
        user = db.query(User).filter(User.id == user_id).first()
        if user:
            user.is_locked = True
            
        # Delete active sessions
        deleted_count = db.query(UserSession).filter(UserSession.user_id == user_id).delete()
        db.commit()
        logger.warning(f"[Playbook] Evicted {deleted_count} active sessions for User ID {user_id} and locked the account.")
        return True
    except Exception as e:
        logger.error(f"[Playbook] Session eviction failed: {e}")
        db.rollback()
        return False
