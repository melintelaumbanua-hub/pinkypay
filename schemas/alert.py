"""
schemas/alert.py — Schema untuk security alert, blokir IP, dan admin actions.
"""

from pydantic import BaseModel
from typing import Optional
from datetime import datetime


class AlertResponse(BaseModel):
    id: int
    user_id: Optional[int]
    alert_type: str
    severity: str
    ip_address: Optional[str]
    description: Optional[str]
    mitre_technique: Optional[str]
    is_resolved: bool
    created_at: datetime

    class Config:
        from_attributes = True


class BlockIPRequest(BaseModel):
    ip_address: str
    reason: Optional[str] = None
    expires_at: Optional[datetime] = None


class UnblockIPRequest(BaseModel):
    ip_address: str


class BlockedIPResponse(BaseModel):
    id: int
    ip_address: str
    reason: Optional[str]
    blocked_by: str
    blocked_at: datetime
    expires_at: Optional[datetime]

    class Config:
        from_attributes = True


class OsqueryRequest(BaseModel):
    query: str


class RemediationTriggerRequest(BaseModel):
    action: str  # block_firewall, unblock_firewall, isolate_container, evict_sessions
    ip: Optional[str] = None
    user_id: Optional[int] = None

