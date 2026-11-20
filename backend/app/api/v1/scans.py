import re

from fastapi import APIRouter, Depends, File, Header, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.core.auth import optional_principal_user_id
from app.repositories.scans import delete_scan, get_scan, list_scans, save_scan
from app.schemas.scan import (
    EmailScanRequest,
    MessageScanRequest,
    ScanDetail,
    ScanHistoryItem,
    ScanResponse,
    UniversalScanRequest,
    UrlScanRequest,
)
from app.services.content_scan import scan_message
from app.services.file_scan import MAX_FILE, scan_file_bytes
from app.services.url_scan import scan_url_locally
from app.services.web_resource_scan import scan_web_resource
from app.services.webhooks import dispatch

router = APIRouter(prefix="/scans", tags=["scans"])


def _persist(db: Session, result: ScanResponse, user_id: str | None, guest_session_id: str | None) -> ScanResponse:
    save_scan(db, result, user_id, guest_session_id)
    if user_id:
        try: dispatch(db,user_id,'scan.completed',result.model_dump(mode='json'))
        except Exception: pass
    return result


def _history(row) -> ScanHistoryItem:
    return ScanHistoryItem(
        id=row.id,
        scanner=row.scanner,
        target=row.target,
        normalized_target=row.normalized_target,
        risk_score=row.risk_score,
        risk_level=row.risk_level,
        confidence=row.confidence,
        created_at=row.created_at.isoformat(),
    )


def _detail(row) -> ScanDetail:
    return ScanDetail(
        **_history(row).model_dump(),
        summary_uz=row.summary_uz,
        evidence=row.evidence or [],
        recommendations=row.recommendations or [],
        limitations=row.limitations or [],
        duration_ms=row.duration_ms,
    )


@router.post("/url", response_model=ScanResponse)
def scan_url(payload: UrlScanRequest, db: Session = Depends(get_db), user_id: str | None = Depends(optional_principal_user_id), x_guest_session: str | None = Header(None)) -> ScanResponse:
    result = scan_web_resource(str(payload.url)) if payload.network_checks else scan_url_locally(str(payload.url))
    return _persist(db, result, user_id, x_guest_session)


@router.post("/message", response_model=ScanResponse)
def message_scan(payload: MessageScanRequest, db: Session = Depends(get_db), user_id: str | None = Depends(optional_principal_user_id), x_guest_session: str | None = Header(None)) -> ScanResponse:
    return _persist(db, scan_message(payload.text, "message"), user_id, x_guest_session)


@router.post("/email", response_model=ScanResponse)
def email_scan(payload: EmailScanRequest, db: Session = Depends(get_db), user_id: str | None = Depends(optional_principal_user_id), x_guest_session: str | None = Header(None)) -> ScanResponse:
    return _persist(db, scan_message(payload.body, "email", payload.sender, payload.subject, payload.headers, payload.attachment_name, payload.attachment_content_type, payload.attachment_size), user_id, x_guest_session)


@router.post("/universal", response_model=ScanResponse)
def universal_scan(payload: UniversalScanRequest, db: Session = Depends(get_db), user_id: str | None = Depends(optional_principal_user_id), x_guest_session: str | None = Header(None)) -> ScanResponse:
    kind = payload.kind
    if kind == "auto":
        kind = "url" if re.match(r"^https?://", payload.content, re.IGNORECASE) else "message"

    if kind == "url":
        result = scan_url_locally(payload.content)
    else:
        result = scan_message(payload.content, kind)
    return _persist(db, result, user_id, x_guest_session)


@router.post("/file", response_model=ScanResponse)
async def file_scan(file: UploadFile = File(...), db: Session = Depends(get_db), user_id: str | None = Depends(optional_principal_user_id), x_guest_session: str | None = Header(None)) -> ScanResponse:
    data = b""
    try:
        data = await file.read(MAX_FILE + 1)
        result = scan_file_bytes(file.filename or "unnamed", data, file.content_type or "")
    except ValueError as exc:
        code = status.HTTP_413_REQUEST_ENTITY_TOO_LARGE if len(data) > MAX_FILE else status.HTTP_422_UNPROCESSABLE_ENTITY
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    finally:
        await file.close()
    return _persist(db, result, user_id, x_guest_session)


@router.get("", response_model=list[ScanHistoryItem])
def history(
    limit: int = Query(50, ge=1, le=100),
    scanner: str | None = Query(None, max_length=40),
    db: Session = Depends(get_db),
    user_id: str | None = Depends(optional_principal_user_id),
    x_guest_session: str | None = Header(None),
) -> list[ScanHistoryItem]:
    return [_history(row) for row in list_scans(db, limit, scanner, user_id, x_guest_session)]


@router.get("/{scan_id}", response_model=ScanDetail)
def detail(scan_id: str, db: Session = Depends(get_db), user_id: str | None = Depends(optional_principal_user_id), x_guest_session: str | None = Header(None)) -> ScanDetail:
    row = get_scan(db, scan_id, user_id, x_guest_session)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan topilmadi.")
    return _detail(row)


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove(scan_id: str, db: Session = Depends(get_db), user_id: str | None = Depends(optional_principal_user_id), x_guest_session: str | None = Header(None)) -> None:
    if not delete_scan(db, scan_id, user_id, x_guest_session):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan topilmadi.")
