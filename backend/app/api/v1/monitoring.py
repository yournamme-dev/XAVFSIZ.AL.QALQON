from datetime import datetime, timezone
from uuid import uuid4
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, HttpUrl
from typing import Literal
from sqlalchemy import or_, select
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.core.auth import optional_user_id
from app.models.platform import MonitoringTarget
from app.repositories.scans import save_scan
from app.services.url_scan import scan_url_locally

router=APIRouter(prefix='/monitoring',tags=['monitoring'])

class Create(BaseModel):
    model_config=ConfigDict(extra='forbid')
    target:HttpUrl
    interval_minutes:int=Field(default=60,ge=15,le=10080)
    kind:Literal['alerts','domain','certificate','threat','activity']='domain'

def out(x):
    return {'id':x.id,'target':x.target,'kind':x.kind,'enabled':x.enabled,'interval_minutes':x.interval_minutes,'last_status':x.last_status,'last_scan_id':x.last_scan_id,'last_checked_at':x.last_checked_at.isoformat() if x.last_checked_at else None}

def scope(user_id:str|None, guest_session:str|None):
    if user_id:
        return MonitoringTarget.user_id==user_id
    guest=(guest_session or '').strip()
    if not guest or len(guest)>128:
        raise HTTPException(400,'Guest session talab qilinadi.')
    return or_(MonitoringTarget.user_id.is_(None), MonitoringTarget.guest_session_id==guest) & (MonitoringTarget.guest_session_id==guest)

@router.get('/targets')
def ls(kind:str|None=None,uid:str=Depends(optional_user_id),x_guest_session:str|None=Header(None),db:Session=Depends(get_db)):
    q=select(MonitoringTarget).where(scope(uid,x_guest_session))
    if kind:q=q.where(MonitoringTarget.kind==kind)
    return [out(x) for x in db.scalars(q.order_by(MonitoringTarget.created_at.desc())).all()]

@router.post('/targets',status_code=201)
def add(p:Create,uid:str=Depends(optional_user_id),x_guest_session:str|None=Header(None),db:Session=Depends(get_db)):
    guest=None if uid else (x_guest_session or '').strip()
    scope(uid,guest)
    x=MonitoringTarget(id=str(uuid4()),user_id=uid,guest_session_id=guest,target=str(p.target),kind=p.kind,interval_minutes=p.interval_minutes)
    db.add(x);db.commit();db.refresh(x);return out(x)

@router.delete('/targets/{target_id}',status_code=204)
def delete(target_id:str,uid:str=Depends(optional_user_id),x_guest_session:str|None=Header(None),db:Session=Depends(get_db)):
    x=db.scalar(select(MonitoringTarget).where(MonitoringTarget.id==target_id,scope(uid,x_guest_session)))
    if not x:raise HTTPException(404,'Monitoring target topilmadi.')
    db.delete(x);db.commit()

@router.post('/targets/{target_id}/check')
def check(target_id:str,uid:str=Depends(optional_user_id),x_guest_session:str|None=Header(None),db:Session=Depends(get_db)):
    x=db.scalar(select(MonitoringTarget).where(MonitoringTarget.id==target_id,scope(uid,x_guest_session)))
    if not x:raise HTTPException(404,'Monitoring target topilmadi.')
    result=scan_url_locally(x.target)
    save_scan(db,result,uid,None if uid else x_guest_session)
    x.last_scan_id=result.scan_id;x.last_status=result.risk.level.value;x.last_checked_at=datetime.now(timezone.utc);db.add(x);db.commit()
    return {'target':out(x),'scan':result}
