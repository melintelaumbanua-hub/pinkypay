"""
schemas/wallet.py — Pydantic schemas untuk wallet, top up, transfer, dan history.
"""

from pydantic import BaseModel, field_validator
from typing import Optional
from decimal import Decimal


class TopUpRequest(BaseModel):
    amount: Decimal

    @field_validator("amount")
    @classmethod
    def amount_positive(cls, v: Decimal) -> Decimal:
        if v <= 0:
            raise ValueError("Jumlah top up harus lebih dari 0")
        return v


class TransferRequest(BaseModel):
    receiver_email: str
    amount: Decimal
    note: Optional[str] = None

    @field_validator("amount")
    @classmethod
    def amount_positive(cls, v: Decimal) -> Decimal:
        if v <= 0:
            raise ValueError("Jumlah transfer harus lebih dari 0")
        return v


class ServicePaymentRequest(BaseModel):
    amount: Decimal
    note: Optional[str] = None

    @field_validator("amount")
    @classmethod
    def amount_positive(cls, v: Decimal) -> Decimal:
        if v <= 0:
            raise ValueError("Jumlah pembayaran harus lebih dari 0")
        return v


class BalanceResponse(BaseModel):
    balance: Decimal
    updated_at: str


class HistoryParams(BaseModel):
    page: int = 1
    limit: int = 10
