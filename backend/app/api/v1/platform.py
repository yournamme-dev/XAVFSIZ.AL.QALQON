from datetime import datetime, timezone
from secrets import token_urlsafe
from uuid import uuid4
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.auth import current_user_id
from app.db.session import get_db
from app.models.platform import UserSetting, ApiKey, Webhook, ActivityEvent, WebhookDelivery

router=APIRouter(prefix='/platform',tags=['platform'])

def now(): return datetime.now(timezone.utc)
class SettingIn(BaseModel):
    model_config=ConfigDict(extra='forbid'); enabled:bool=False; value:str=Field(default='',max_length=2000)
class ApiKeyIn(BaseModel):
    model_config=ConfigDict(extra='forbid'); name:str=Field(min_length=2,max_length=80)
class WebhookIn(BaseModel):
    model_config=ConfigDict(extra='forbid'); url:str=Field(min_length=8,max_length=1000); event:str=Field(default='scan.completed',max_length=80)

def log(db,uid,action,detail=''):
    db.add(ActivityEvent(id=str(uuid4()),user_id=uid,action=action,detail=detail[:1000])); db.commit()

@router.get('/settings/{key}')
def get_setting(key:str,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    x=db.scalar(select(UserSetting).where(UserSetting.user_id==uid,UserSetting.key==key)); return {'key':key,'enabled':bool(x.enabled) if x else False,'value':x.value if x else ''}
@router.put('/settings/{key}')
def put_setting(key:str,p:SettingIn,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    x=db.scalar(select(UserSetting).where(UserSetting.user_id==uid,UserSetting.key==key))
    if not x:x=UserSetting(id=str(uuid4()),user_id=uid,key=key);db.add(x)
    x.enabled=p.enabled;x.value=p.value;x.updated_at=now();db.commit();log(db,uid,'setting.updated',key);return {'key':key,'enabled':x.enabled,'value':x.value}
@router.get('/api-keys')
def api_keys(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    return [{'id':x.id,'name':x.name,'prefix':x.prefix,'usage_count':x.usage_count,'last_used_at':x.last_used_at.isoformat() if x.last_used_at else None,'created_at':x.created_at.isoformat()} for x in db.scalars(select(ApiKey).where(ApiKey.user_id==uid,ApiKey.revoked_at.is_(None))).all()]
@router.post('/api-keys',status_code=201)
def create_key(p:ApiKeyIn,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    raw='xq_'+token_urlsafe(32); import hashlib
    x=ApiKey(id=str(uuid4()),user_id=uid,name=p.name.strip(),prefix=raw[:10],key_hash=hashlib.sha256(raw.encode()).hexdigest());db.add(x);db.commit();log(db,uid,'api_key.created',x.name);return {'id':x.id,'name':x.name,'prefix':x.prefix,'key':raw,'created_at':x.created_at.isoformat()}
@router.delete('/api-keys/{id}',status_code=204)
def delete_key(id:str,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    x=db.get(ApiKey,id)
    if not x or x.user_id!=uid:raise HTTPException(404,'API kalit topilmadi.')
    db.delete(x);db.commit()
@router.get('/webhooks')
def webhooks(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    return [{'id':x.id,'url':x.url,'event':x.event,'enabled':x.enabled} for x in db.scalars(select(Webhook).where(Webhook.user_id==uid)).all()]
@router.post('/webhooks',status_code=201)
def add_webhook(p:WebhookIn,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    x=Webhook(id=str(uuid4()),user_id=uid,url=p.url,event=p.event,secret=token_urlsafe(32));db.add(x);db.commit();return {'id':x.id,'url':x.url,'event':x.event,'enabled':x.enabled,'secret':x.secret}
@router.delete('/webhooks/{id}',status_code=204)
def del_webhook(id:str,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    x=db.get(Webhook,id)
    if not x or x.user_id!=uid:raise HTTPException(404,'Webhook topilmadi.')
    db.delete(x);db.commit()
@router.get('/activity')
def activity(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    xs=db.scalars(select(ActivityEvent).where(ActivityEvent.user_id==uid).order_by(ActivityEvent.created_at.desc()).limit(100)).all();return [{'id':x.id,'action':x.action,'detail':x.detail,'created_at':x.created_at.isoformat()} for x in xs]

@router.get('/webhook-deliveries')
def webhook_deliveries(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    ids=select(Webhook.id).where(Webhook.user_id==uid)
    xs=db.scalars(select(WebhookDelivery).where(WebhookDelivery.webhook_id.in_(ids)).order_by(WebhookDelivery.created_at.desc()).limit(100)).all()
    return [{'id':x.id,'webhook_id':x.webhook_id,'event':x.event,'status':x.status,'attempts':x.attempts,'response_code':x.response_code,'last_error':x.last_error,'created_at':x.created_at.isoformat()} for x in xs]
