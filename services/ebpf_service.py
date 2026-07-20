"""
ebpf_service.py — eBPF Loader and Active Defence Service.
Compiles and loads remediation/ebpf_xdp.c on Linux kernels, and provides
a fallback simulation engine for Windows/macOS.
"""

import os
import logging
import random
from typing import Dict, List

logger = logging.getLogger(__name__)

# Try to import BCC (BPF Compiler Collection)
_bcc_available = False
_bpf_program = None
BPF = None

try:
    if os.name != 'nt': # Do not try on Windows
        from bcc import BPF
        _bcc_available = True
except ImportError:
    pass

# Global storage for mock eBPF drop statistics
_mock_drop_counts: Dict[str, int] = {}
_monitored_ips: List[str] = []

def init_ebpf():
    """Compile and load the XDP program if BCC is available."""
    global _bpf_program, _bcc_available
    
    if not _bcc_available:
        logger.info("[eBPF] BCC not available (running on Windows/Mac or missing dependencies). Falling back to XDP simulation mode.")
        return False
        
    try:
        c_code_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "remediation", "ebpf_xdp.c")
        if not os.path.exists(c_code_path):
            logger.error(f"[eBPF] Source code not found at {c_code_path}")
            return False
            
        logger.info(f"[eBPF] Compiling kernel program from {c_code_path}...")
        _bpf_program = BPF(src_file=c_code_path)
        
        # Attach to the default network interface
        fn = _bpf_program.load_func("xdp_drop_ip", BPF.XDP)
        # We attach to lo (loopback) or eth0 as default
        _bpf_program.attach_xdp("eth0", fn, 0)
        logger.info("[eBPF] Active defence XDP filter attached successfully to eth0.")
        return True
    except Exception as e:
        logger.error(f"[eBPF] Failed to load kernel program: {e}. Falling back to simulation.")
        _bcc_available = False
        return False


def register_blocked_ip(ip: str):
    """Add an IP address to the eBPF blocked map."""
    global _bpf_program, _bcc_available
    
    if ip not in _monitored_ips:
        _monitored_ips.append(ip)
        
    if _bcc_available and _bpf_program:
        try:
            import socket
            import struct
            # Convert string IP to integer
            packed_ip = socket.inet_aton(ip)
            ip_val = struct.unpack("!I", packed_ip)[0]
            
            # Update the blocked_ips map in the kernel
            blocked_ips_map = _bpf_program["blocked_ips"]
            blocked_ips_map[blocked_ips_map.Key(ip_val)] = blocked_ips_map.Value(1)
            logger.info(f"[eBPF] Registered IP {ip} in kernel blocklist map.")
        except Exception as e:
            logger.error(f"[eBPF] Failed to register IP in kernel map: {e}")
    else:
        # Simulation mode: initialize mock stats
        if ip not in _mock_drop_counts:
            _mock_drop_counts[ip] = 0
        logger.info(f"[eBPF Simulation] IP {ip} registered in simulated XDP_DROP map.")


def unregister_blocked_ip(ip: str):
    """Remove an IP address from the eBPF map."""
    global _bpf_program, _bcc_available
    
    if ip in _monitored_ips:
        _monitored_ips.remove(ip)
        
    if _bcc_available and _bpf_program:
        try:
            import socket
            import struct
            packed_ip = socket.inet_aton(ip)
            ip_val = struct.unpack("!I", packed_ip)[0]
            
            blocked_ips_map = _bpf_program["blocked_ips"]
            del blocked_ips_map[blocked_ips_map.Key(ip_val)]
            logger.info(f"[eBPF] Removed IP {ip} from kernel blocklist map.")
        except Exception as e:
            logger.error(f"[eBPF] Failed to remove IP from kernel map: {e}")
    else:
        if ip in _mock_drop_counts:
            del _mock_drop_counts[ip]
        logger.info(f"[eBPF Simulation] IP {ip} removed from simulated XDP_DROP map.")


def get_drop_stats() -> List[dict]:
    """Retrieve packet drop counts per blocked IP address."""
    global _bpf_program, _bcc_available
    stats = []
    
    if _bcc_available and _bpf_program:
        try:
            import socket
            import struct
            drop_stats_map = _bpf_program["drop_stats"]
            for key, val in drop_stats_map.items():
                ip_val = key.value
                # Convert integer IP back to string
                packed_ip = struct.pack("!I", ip_val)
                ip = socket.inet_ntoa(packed_ip)
                stats.append({
                    "ip": ip,
                    "packets_dropped": val.value,
                    "mode": "kernel (XDP_DROP)"
                })
        except Exception as e:
            logger.error(f"[eBPF] Failed to read kernel drop statistics: {e}")
    else:
        # Simulation: randomly increment drops for active blocked IPs to mimic active attack attempts
        for ip in _monitored_ips:
            if ip not in _mock_drop_counts:
                _mock_drop_counts[ip] = 0
            # Simulatably increment by 0-3 packets
            _mock_drop_counts[ip] += random.randint(0, 3)
            stats.append({
                "ip": ip,
                "packets_dropped": _mock_drop_counts[ip],
                "mode": "simulated (XDP_DROP)"
            })
            
    return stats

# Initialize on module loading
init_ebpf()
