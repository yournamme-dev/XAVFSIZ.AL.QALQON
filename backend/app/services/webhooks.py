import ipaddress,json,socket,time
from datetime import datetime,timezone
from uuid import uuid4
from urllib.parse import urlparse
import httpx
from sqlalchemy import select
from app.models.platform import Webhook,WebhookDelivery
from app.services.providers import webhook_signature

def _safe(url):
    p=urlparse(url)
    if p.scheme!='https' or not p.hostname:return False
    try:
        for info in socket.getaddrinfo(p.hostname,p.port or 443,type=socket.SOCK_STREAM):
            ip=ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:return False
    except Exception:return False
    return True

def dispatch(db,user_id,event,payload):
    hooks=db.scalars(select(Webhook).where(Webhook.user_id==user_id,Webhook.enabled.is_(True),Webhook.event==event)).all()
    body=json.dumps({'event':event,'created_at':datetime.now(timezone.utc).isoformat(),'data':payload},ensure_ascii=False,separators=(',',':')).encode()
    for h in hooks:
        d=WebhookDelivery(id=str(uuid4()),webhook_id=h.id,event=event,status='pending',attempts=0);db.add(d);db.commit()
        if not _safe(h.url):d.status='failed';d.last_error='Only public HTTPS webhook URLs are allowed';db.commit();continue
        for attempt in range(1,4):
            d.attempts=attempt
            try:
                headers={'Content-Type':'application/json','X-Qalqon-Event':event,'X-Qalqon-Signature':webhook_signature(h.secret,body)}
                r=httpx.post(h.url,content=body,headers=headers,timeout=8,follow_redirects=False);d.response_code=r.status_code
                if 200<=r.status_code<300:d.status='delivered';d.last_error='';db.commit();break
                d.last_error=f'HTTP {r.status_code}'
            except Exception as exc:d.last_error=type(exc).__name__
            d.status='failed';db.commit()
            if attempt<3:time.sleep(.15*attempt)
