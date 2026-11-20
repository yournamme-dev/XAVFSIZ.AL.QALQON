from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.scan import ScanRecord
from app.schemas.scan import ScanResponse


def save_scan(db: Session, result: ScanResponse, user_id: str | None = None, guest_session_id: str | None = None) -> ScanRecord:
    row = ScanRecord(
        id=result.scan_id,
        scanner=result.scanner,
        user_id=user_id,
        guest_session_id=guest_session_id,
        target=result.target,
        normalized_target=result.normalized_target,
        risk_score=result.risk.score,
        risk_level=result.risk.level.value,
        confidence=result.risk.confidence,
        summary_uz=result.summary_uz,
        evidence=[item.model_dump(mode="json") for item in result.evidence],
        recommendations=result.recommendations,
        limitations=result.limitations,
        duration_ms=result.duration_ms,
    )
    try:
        db.add(row)
        db.commit()
        db.refresh(row)
        return row
    except Exception:
        db.rollback()
        raise


def list_scans(db: Session, limit: int = 50, scanner: str | None = None, user_id: str | None = None, guest_session_id: str | None = None) -> list[ScanRecord]:
    query = select(ScanRecord)
    if user_id:
        query = query.where(ScanRecord.user_id == user_id)
    elif guest_session_id:
        query = query.where(ScanRecord.user_id.is_(None), ScanRecord.guest_session_id == guest_session_id)
    else:
        query = query.where(False)
    if scanner:
        query = query.where(ScanRecord.scanner == scanner)
    query = query.order_by(ScanRecord.created_at.desc()).limit(limit)
    return list(db.scalars(query))


def get_scan(db: Session, scan_id: str, user_id: str | None = None, guest_session_id: str | None = None) -> ScanRecord | None:
    row = db.get(ScanRecord, scan_id)
    if row is None: return None
    if user_id and row.user_id == user_id: return row
    if not user_id and guest_session_id and row.user_id is None and row.guest_session_id == guest_session_id: return row
    return None


def delete_scan(db: Session, scan_id: str, user_id: str | None = None, guest_session_id: str | None = None) -> bool:
    row = get_scan(db, scan_id, user_id, guest_session_id)
    if row is None:
        return False
    try:
        db.delete(row)
        db.commit()
        return True
    except Exception:
        db.rollback()
        raise
