"""
schemas/transaction.py — Schema respons untuk data transaksi.
"""

from pydantic import BaseModel
from typing import Optional
from datetime import datetime
from decimal import Decimal


class TransactionResponse(BaseModel):
    id: int
    type: str
    amount: Decimal
    status: str
    note: Optional[str]
    sender_id: Optional[int]
    receiver_id: int
    created_at: datetime

    class Config:
        from_attributes = True
