"""
osquery_service.py — Native Osquery Engine simulator.
Provides an in-memory SQLite database that indexes system, connection, port,
and file integrity telemetry, queryable via standard SQL.
"""

import sqlite3
import os
import hashlib
import logging
import psutil
import platform
from datetime import datetime
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

# Sensitive files to monitor for integrity
MONITORED_FILES = [
    ".env",
    "config.py",
    "main.py",
    "database.py",
    "requirements.txt",
]

# In-memory SQLite connection
_conn = sqlite3.connect(":memory:", check_same_thread=False)
_conn.row_factory = sqlite3.Row

# Cache for file integrity tracking
_file_hashes_cache = {}

def init_tables():
    """Create schema tables in-memory."""
    cursor = _conn.cursor()
    
    # 1. System Info Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS system_info (
            hostname TEXT,
            os TEXT,
            cpu_percent REAL,
            ram_percent REAL,
            active_connections INTEGER,
            updated_at TIMESTAMP
        )
    """)
    
    # 2. Network Connections Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS network_connections (
            fd INTEGER,
            family TEXT,
            type TEXT,
            local_address TEXT,
            local_port INTEGER,
            remote_address TEXT,
            remote_port INTEGER,
            status TEXT,
            pid INTEGER
        )
    """)
    
    # 3. Listening Ports Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS listening_ports (
            port INTEGER,
            address TEXT,
            protocol TEXT,
            status TEXT,
            pid INTEGER
        )
    """)
    
    # 4. File Integrity Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS file_integrity (
            filename TEXT PRIMARY KEY,
            filepath TEXT,
            sha256 TEXT,
            size_bytes INTEGER,
            status TEXT, -- NORMAL, MODIFIED, ADDED, DELETED
            last_checked TIMESTAMP
        )
    """)
    _conn.commit()


def refresh_telemetry():
    """Gather live data and refresh SQLite tables."""
    cursor = _conn.cursor()
    
    # --- Refresh System Info ---
    cursor.execute("DELETE FROM system_info")
    cpu = psutil.cpu_percent()
    ram = psutil.virtual_memory().percent
    
    # Count active connections
    try:
        conns = psutil.net_connections(kind="inet")
        active_conn = sum(1 for c in conns if c.status == "ESTABLISHED")
    except Exception:
        active_conn = 0
        conns = []

    cursor.execute(
        "INSERT INTO system_info VALUES (?, ?, ?, ?, ?, ?)",
        (platform.node(), platform.system(), cpu, ram, active_conn, datetime.utcnow())
    )
    
    # --- Refresh Network Connections ---
    cursor.execute("DELETE FROM network_connections")
    for c in conns:
        # Resolve addresses safely
        laddr_ip = c.laddr.ip if c.laddr else ""
        laddr_port = c.laddr.port if c.laddr else None
        raddr_ip = c.raddr.ip if c.raddr else ""
        raddr_port = c.raddr.port if c.raddr else None
        
        cursor.execute(
            "INSERT INTO network_connections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (c.fd, str(c.family), str(c.type), laddr_ip, laddr_port, raddr_ip, raddr_port, c.status, c.pid)
        )
        
    # --- Refresh Listening Ports ---
    cursor.execute("DELETE FROM listening_ports")
    for c in conns:
        if c.status == "LISTEN" and c.laddr:
            cursor.execute(
                "INSERT INTO listening_ports VALUES (?, ?, ?, ?, ?)",
                (c.laddr.port, c.laddr.ip, "TCP" if c.type == 1 else "UDP", c.status, c.pid)
            )
            
    # --- Refresh File Integrity ---
    # Mark existing files as DELETED initially, then update if found
    cursor.execute("UPDATE file_integrity SET status = 'DELETED'")
    
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for fname in MONITORED_FILES:
        fpath = os.path.join(base_dir, fname)
        if os.path.exists(fpath):
            try:
                # Compute SHA256 hash
                hasher = hashlib.sha256()
                with open(fpath, "rb") as f:
                    while chunk := f.read(4096):
                        hasher.update(chunk)
                file_hash = hasher.hexdigest()
                size = os.path.getsize(fpath)
                
                # Determine status
                if fname not in _file_hashes_cache:
                    status = "NORMAL"
                    _file_hashes_cache[fname] = file_hash
                elif _file_hashes_cache[fname] != file_hash:
                    status = "MODIFIED"
                    _file_hashes_cache[fname] = file_hash
                    logger.warning(f"[XDR OSQUERY] File integrity violation: {fname} has been modified!")
                else:
                    status = "NORMAL"
                    
                cursor.execute("""
                    INSERT INTO file_integrity (filename, filepath, sha256, size_bytes, status, last_checked)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(filename) DO UPDATE SET
                        sha256=excluded.sha256,
                        size_bytes=excluded.size_bytes,
                        status=excluded.status,
                        last_checked=excluded.last_checked
                """, (fname, fpath, file_hash, size, status, datetime.utcnow()))
            except Exception as e:
                logger.error(f"Error computing hash for {fname}: {e}")
                
    # Clean up deleted files from DB
    cursor.execute("DELETE FROM file_integrity WHERE status = 'DELETED'")
    _conn.commit()


def execute_query(sql_query: str) -> List[Dict[str, Any]]:
    """
    Safely execute a SQL query on the OS telemetry database.
    Only allows read (SELECT) operations.
    """
    refresh_telemetry()
    
    clean_query = sql_query.strip().lower()
    if not clean_query.startswith("select"):
        raise ValueError("Only SELECT queries are allowed for telemetry extraction.")
        
    cursor = _conn.cursor()
    try:
        cursor.execute(sql_query)
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    except Exception as e:
        logger.error(f"Osquery SQL execution failed: {e}")
        raise e

# Auto-initialize on import
init_tables()
refresh_telemetry()
