from uuid import uuid4
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.auth import current_user_id
from app.db.session import get_db
from app.models.platform import Team,TeamMember,TeamAuditEvent
router=APIRouter(prefix='/teams',tags=['teams'])
class Create(BaseModel): model_config=ConfigDict(extra='forbid'); name:str=Field(min_length=2,max_length=120)
def audit(db,team,uid,action,detail=''):
    db.add(TeamAuditEvent(id=str(uuid4()),team_id=team,actor_user_id=uid,action=action,detail=detail[:1000]));db.commit()
def out(t):return {'id':t.id,'name':t.name,'owner_id':t.owner_id,'created_at':t.created_at.isoformat()}
@router.get('')
def ls(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    ids=select(TeamMember.team_id).where(TeamMember.user_id==uid);return [out(x) for x in db.scalars(select(Team).where((Team.owner_id==uid)|(Team.id.in_(ids)))).all()]
@router.post('',status_code=201)
def create(p:Create,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    t=Team(id=str(uuid4()),name=p.name.strip(),owner_id=uid);db.add(t);db.flush();db.add(TeamMember(id=str(uuid4()),team_id=t.id,user_id=uid,role='owner'));db.commit();db.refresh(t);audit(db,t.id,uid,'team.created',t.name);return out(t)
@router.delete('/{team_id}',status_code=204)
def delete(team_id:str,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    t=db.get(Team,team_id)
    if not t or t.owner_id!=uid:raise HTTPException(404,'Team topilmadi yoki ruxsat yo‘q.')
    db.delete(t);db.commit()

class MemberIn(BaseModel):
    model_config=ConfigDict(extra='forbid'); email:str=Field(min_length=3,max_length=320); role:str=Field(default='member',pattern='^(member|admin)$')
def _owned(db,team_id,uid):
    t=db.get(Team,team_id)
    if not t or t.owner_id!=uid: raise HTTPException(404,'Team topilmadi yoki ruxsat yo‘q.')
    return t
@router.get('/{team_id}/members')
def members(team_id:str,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    _owned(db,team_id,uid); from app.models.platform import User
    rows=db.execute(select(TeamMember,User).join(User,User.id==TeamMember.user_id).where(TeamMember.team_id==team_id)).all()
    return [{'id':m.id,'user_id':u.id,'email':u.email,'display_name':u.display_name,'role':m.role} for m,u in rows]
@router.post('/{team_id}/members',status_code=201)
def add_member(team_id:str,p:MemberIn,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    _owned(db,team_id,uid); from app.models.platform import User
    u=db.scalar(select(User).where(User.email==p.email.lower().strip()))
    if not u:raise HTTPException(404,'Bu email bilan ro‘yxatdan o‘tgan foydalanuvchi topilmadi.')
    exists=db.scalar(select(TeamMember).where(TeamMember.team_id==team_id,TeamMember.user_id==u.id))
    if exists:raise HTTPException(409,'Foydalanuvchi allaqachon jamoada.')
    m=TeamMember(id=str(uuid4()),team_id=team_id,user_id=u.id,role=p.role);db.add(m);db.commit();audit(db,team_id,uid,'member.added',u.email);return {'id':m.id,'user_id':u.id,'email':u.email,'role':m.role}
@router.patch('/{team_id}/members/{member_id}')
def role(team_id:str,member_id:str,p:MemberIn,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    _owned(db,team_id,uid);m=db.get(TeamMember,member_id)
    if not m or m.team_id!=team_id:raise HTTPException(404,'A’zo topilmadi.')
    if m.user_id==uid:raise HTTPException(400,'Owner rolini bu endpoint orqali o‘zgartirib bo‘lmaydi.')
    m.role=p.role;db.commit();return {'id':m.id,'user_id':m.user_id,'role':m.role}
@router.delete('/{team_id}/members/{member_id}',status_code=204)
def remove_member(team_id:str,member_id:str,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    _owned(db,team_id,uid);m=db.get(TeamMember,member_id)
    if not m or m.team_id!=team_id or m.user_id==uid:raise HTTPException(404,'A’zo topilmadi yoki o‘chirish mumkin emas.')
    db.delete(m);db.commit()

@router.get('/{team_id}/audit')
def audit_log(team_id:str,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    _owned(db,team_id,uid)
    xs=db.scalars(select(TeamAuditEvent).where(TeamAuditEvent.team_id==team_id).order_by(TeamAuditEvent.created_at.desc()).limit(200)).all()
    return [{'id':x.id,'actor_user_id':x.actor_user_id,'action':x.action,'detail':x.detail,'created_at':x.created_at.isoformat()} for x in xs]
