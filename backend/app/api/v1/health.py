from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.session import get_db

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict:
    settings = get_settings()
    return {
        "ok": True,
        "service": "xavfsiz-da-qalqon-api",
        "version": settings.app_version,
        "environment": settings.environment,
        "time": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/ready")
def ready(db: Session = Depends(get_db)) -> dict:
    """Readiness probe: success means the API can reach its primary database."""
    db.execute(text("SELECT 1"))
    return {"ok": True, "checks": {"api": "ok", "database": "ok"}}
