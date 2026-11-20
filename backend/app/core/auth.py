import base64, hashlib, hmac, json, os, time
from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.db.session import get_db

def hash_password(password:str)->str:
    salt=os.urandom(16); rounds=310_000; digest=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,rounds)
    return f'pbkdf2_sha256${rounds}${base64.urlsafe_b64encode(salt).decode()}${base64.urlsafe_b64encode(digest).decode()}'
def verify_password(password:str, encoded:str)->bool:
    try:
        _,r,s,d=encoded.split('$',3); salt=base64.urlsafe_b64decode(s); expected=base64.urlsafe_b64decode(d); got=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,int(r)); return hmac.compare_digest(got,expected)
    except Exception:return False
def create_token(user_id:str,ttl:int=86400)->str:
    payload={'sub':user_id,'exp':int(time.time())+ttl,'jti':base64.urlsafe_b64encode(os.urandom(18)).decode().rstrip('=')}
    raw=base64.urlsafe_b64encode(json.dumps(payload,separators=(',',':')).encode()).rstrip(b'='); sig=hmac.new(get_settings().secret_key.encode(),raw,hashlib.sha256).digest(); return raw.decode()+'.'+base64.urlsafe_b64encode(sig).rstrip(b'=').decode()
def _payload(token:str)->dict:
    try:
        a,b=token.split('.',1); raw=a.encode(); pad=lambda x:x+'='*(-len(x)%4); sig=base64.urlsafe_b64decode(pad(b)); expected=hmac.new(get_settings().secret_key.encode(),raw,hashlib.sha256).digest()
        if not hmac.compare_digest(sig,expected):raise ValueError
        p=json.loads(base64.urlsafe_b64decode(pad(a)))
        if int(p['exp'])<int(time.time()):raise ValueError
        return p
    except Exception:raise HTTPException(status_code=401,detail='Token yaroqsiz yoki muddati tugagan.')
def token_user(token:str)->str:return str(_payload(token)['sub'])
def _session_ok(token:str,db:Session)->str:
    uid=token_user(token); from app.models.platform import UserSession
    row=db.scalar(select(UserSession).where(UserSession.token_hash==hashlib.sha256(token.encode()).hexdigest()))
    # Backward compatibility for tokens issued before session migration; new tokens are always session-backed.
    if row and row.revoked_at is not None:raise HTTPException(401,'Sessiya bekor qilingan.')
    return uid
def current_user_id(authorization:str|None=Header(None),db:Session=Depends(get_db))->str:
    if not authorization or not authorization.startswith('Bearer '):raise HTTPException(401,'Authorization talab qilinadi.')
    return _session_ok(authorization[7:].strip(),db)
def optional_user_id(authorization:str|None=Header(None),db:Session=Depends(get_db))->str|None:
    if not authorization or not authorization.startswith('Bearer '):return None
    return _session_ok(authorization[7:].strip(),db)
def api_key_user_id(x_api_key:str|None=Header(None),db:Session=Depends(get_db))->str|None:
    if not x_api_key:return None
    if not x_api_key.startswith('xq_') or len(x_api_key)<24:raise HTTPException(401,'API kalit yaroqsiz.')
    from app.models.platform import ApiKey
    key_hash=hashlib.sha256(x_api_key.encode()).hexdigest(); row=db.scalar(select(ApiKey).where(ApiKey.key_hash==key_hash,ApiKey.revoked_at.is_(None)))
    if not row:raise HTTPException(401,'API kalit yaroqsiz yoki bekor qilingan.')
    from datetime import datetime,timezone
    row.last_used_at=datetime.now(timezone.utc);row.usage_count=int(row.usage_count or 0)+1;db.commit();return row.user_id
def optional_principal_user_id(authorization:str|None=Header(None),x_api_key:str|None=Header(None),db:Session=Depends(get_db))->str|None:
    if authorization:
        if not authorization.startswith('Bearer '):raise HTTPException(401,'Authorization yaroqsiz.')
        return _session_ok(authorization[7:].strip(),db)
    if x_api_key:return api_key_user_id(x_api_key,db)
    return None
