#backend/app/routers/transactions.py
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.db import get_db
from app.models import Transaction
from app.schemas import TransactionOut

router = APIRouter(prefix="/accounts", tags=["transactions"])

@router.get("/{transaction_id}", response_model=TransactionOut)
def get_transaction(transaction_id: int, db: Session = Depends(get_db)):
    transaction = db.query(Transaction).filter(Transaction.id == transaction_id).first()
    if not transaction:
        raise HTTPException(status_code=404, detail="Transaction not found")
    return transaction
    
@router.get("/{account_id}/transactions", response_model=list[TransactionOut])
def get_transactions_by_account(account_id: int, db: Session = Depends(get_db)):
    transactions = db.query(Transaction).filter(Transaction.account_id == account_id).all()
    if not transactions:
        raise HTTPException(status_code=404, detail="No transactions found for this account")
    return transactions