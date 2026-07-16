import logging

from fastapi import FastAPI, APIRouter
from sqlalchemy import text
from app.db import engine
from app.routers.transactions import router as transactions_router
from app.routers.assistant import chat_router as assistant_router


app = FastAPI()
health_router = APIRouter(prefix="/health", tags=["health"])
logger = logging.getLogger(__name__)

@app.get("/")
def root():
    return {"message": "copilot-financeiro backend is running!"}

@health_router.get("")
def health_check():
    return {"status": "healthy 2 "}

@health_router.get("/db")
def health_check_db():
    try:
        with engine.connect() as connection:
            result = connection.execute(text("SELECT 1"))
            if result.scalar() == 1:
                return {"status": "database connection healthy"}
            else:
                return {"status": "database connection unhealthy"}
    except Exception as exc:
        logger.warning("Database health check failed: error_type=%s", type(exc).__name__)
        return {"status": "database connection unhealthy"}

app.include_router(health_router)
app.include_router(transactions_router)
app.include_router(assistant_router)
