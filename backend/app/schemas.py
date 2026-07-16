#backend/app/schemas.py
from pydantic import BaseModel 
from datetime import datetime
from decimal import Decimal

class TransactionOut(BaseModel):
    id: int
    amount: Decimal
    description: str | None = None
    category: str | None = None
    account_id: int
    created_at: datetime

    class Config:
        from_attributes = True