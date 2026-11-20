import hashlib,json,secrets
from datetime import datetime,timezone
from uuid import uuid4
from app.services import totp
from fastapi import APIRouter,Depends,Header,HTTPException,Request
from pydantic import BaseModel,ConfigDict,Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.auth import create_token,current_user_id,hash_password,verify_password,token_user
from app.db.session import get_db
from app.models.platform import User,UserSession,TwoFactorSecret
router=APIRouter(prefix='/auth',tags=['auth'])
class Register(BaseModel):model_config=ConfigDict(extra='forbid');email:str=Field(min_length=5,max_length=320,pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$");password:str=Field(min_length=10,max_length=128);display_name:str=Field(default='',max_length=120)
class Login(BaseModel):model_config=ConfigDict(extra='forbid');email:str=Field(min_length=5,max_length=320);password:str;otp:str|None=None
class OtpIn(BaseModel):code:str=Field(min_length=6,max_length=32)
def view(u):return {'id':u.id,'email':u.email,'display_name':u.display_name,'created_at':u.created_at.isoformat()}
def _issue(u,db,request):
    token=create_token(u.id); db.add(UserSession(id=str(uuid4()),user_id=u.id,token_hash=hashlib.sha256(token.encode()).hexdigest(),user_agent=(request.headers.get('user-agent') or '')[:500],ip_hint=(request.client.host if request.client else '')[:80]));db.commit();return {'access_token':token,'token_type':'bearer','user':view(u)}
@router.post('/register',status_code=201)
def register(p:Register,request:Request,db:Session=Depends(get_db)):
    email=p.email.lower()
    if db.scalar(select(User).where(User.email==email)):raise HTTPException(409,'Email allaqachon ro‘yxatdan o‘tgan.')
    u=User(id=str(uuid4()),email=email,password_hash=hash_password(p.password),display_name=p.display_name.strip());db.add(u);db.commit();db.refresh(u);return _issue(u,db,request)
@router.post('/login')
def login(p:Login,request:Request,db:Session=Depends(get_db)):
    u=db.scalar(select(User).where(User.email==p.email.lower()))
    if not u or not verify_password(p.password,u.password_hash) or not u.is_active:raise HTTPException(401,'Email yoki parol noto‘g‘ri.')
    tf=db.get(TwoFactorSecret,u.id)
    if tf and tf.enabled:
        ok=bool(p.otp and totp.verify(tf.secret,p.otp,1))
        if not ok and p.otp:
            hs=json.loads(tf.recovery_hashes or '[]'); h=hashlib.sha256(p.otp.encode()).hexdigest(); ok=h in hs
            if ok:hs.remove(h);tf.recovery_hashes=json.dumps(hs);db.commit()
        if not ok:raise HTTPException(401,'2FA kodi talab qilinadi yoki noto‘g‘ri.')
    return _issue(u,db,request)
@router.get('/me')
def me(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    u=db.get(User,uid)
    if not u:raise HTTPException(404,'Foydalanuvchi topilmadi.')
    tf=db.get(TwoFactorSecret,uid);return {**view(u),'two_factor_enabled':bool(tf and tf.enabled)}
@router.post('/2fa/setup')
def setup_2fa(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    u=db.get(User,uid);secret=totp.random_base32();recovery=[secrets.token_hex(5) for _ in range(8)];row=db.get(TwoFactorSecret,uid)
    if not row:row=TwoFactorSecret(user_id=uid,secret=secret);db.add(row)
    row.secret=secret;row.enabled=False;row.recovery_hashes=json.dumps([hashlib.sha256(x.encode()).hexdigest() for x in recovery]);db.commit()
    return {'secret':secret,'otpauth_uri':totp.provisioning_uri(secret,u.email),'recovery_codes':recovery}
@router.post('/2fa/enable')
def enable_2fa(p:OtpIn,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    row=db.get(TwoFactorSecret,uid)
    if not row or not totp.verify(row.secret,p.code,1):raise HTTPException(400,'TOTP kodi noto‘g‘ri.')
    row.enabled=True;db.commit();return {'enabled':True}
@router.delete('/2fa',status_code=204)
def disable_2fa(p:OtpIn,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    row=db.get(TwoFactorSecret,uid)
    if not row or not totp.verify(row.secret,p.code,1):raise HTTPException(400,'TOTP kodi noto‘g‘ri.')
    db.delete(row);db.commit()
@router.get('/sessions')
def sessions(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    xs=db.scalars(select(UserSession).where(UserSession.user_id==uid).order_by(UserSession.created_at.desc())).all();return [{'id':x.id,'user_agent':x.user_agent,'ip_hint':x.ip_hint,'created_at':x.created_at.isoformat(),'last_seen_at':x.last_seen_at.isoformat(),'revoked':x.revoked_at is not None} for x in xs]
@router.delete('/sessions/{sid}',status_code=204)
def revoke(sid:str,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    x=db.get(UserSession,sid)
    if not x or x.user_id!=uid:raise HTTPException(404,'Sessiya topilmadi.')
    x.revoked_at=datetime.now(timezone.utc);db.commit()
@router.post('/logout',status_code=204)
def logout(authorization:str|None=Header(None),uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    token=authorization[7:].strip();x=db.scalar(select(UserSession).where(UserSession.token_hash==hashlib.sha256(token.encode()).hexdigest(),UserSession.user_id==uid))
    if x:x.revoked_at=datetime.now(timezone.utc);db.commit()
