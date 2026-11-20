import httpx
from fastapi import APIRouter,Depends,HTTPException
from pydantic import BaseModel,HttpUrl
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.auth import current_user_id
from app.core.config import get_settings
from app.db.session import get_db
from app.models.platform import Subscription,User
router=APIRouter(prefix='/billing',tags=['billing'])
class Checkout(BaseModel):plan:str;success_url:HttpUrl;cancel_url:HttpUrl
def _stripe(method,path,data=None):
    s=get_settings()
    if not s.stripe_secret_key:raise HTTPException(503,'Stripe provider sozlanmagan.')
    with httpx.Client(timeout=15) as c:r=c.request(method,'https://api.stripe.com/v1'+path,auth=(s.stripe_secret_key,''),data=data)
    if r.status_code>=400:raise HTTPException(502,'Stripe provider xatosi.')
    return r.json()
@router.get('/plans')
def plans():
    s=get_settings();enabled=bool(s.stripe_secret_key and s.stripe_pro_price_id)
    return {'plans':[{'id':'free','name':'Free','active':True},{'id':'pro','name':'Pro','active':enabled},{'id':'team','name':'Team','active':bool(s.stripe_secret_key and s.stripe_team_price_id)}],'payments_enabled':enabled,'provider':'stripe'}
@router.post('/checkout')
def checkout(p:Checkout,uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    s=get_settings();price={'pro':s.stripe_pro_price_id,'team':s.stripe_team_price_id}.get(p.plan)
    if not price:raise HTTPException(400,'Bu tarif uchun Stripe price ID sozlanmagan.')
    u=db.get(User,uid);sub=db.scalar(select(Subscription).where(Subscription.user_id==uid));data={'mode':'subscription','line_items[0][price]':price,'line_items[0][quantity]':'1','success_url':str(p.success_url),'cancel_url':str(p.cancel_url),'client_reference_id':uid,'metadata[user_id]':uid,'metadata[plan]':p.plan,'subscription_data[metadata][user_id]':uid,'subscription_data[metadata][plan]':p.plan,'customer_email':u.email}
    if sub and sub.provider_customer_id:data.pop('customer_email',None);data['customer']=sub.provider_customer_id
    x=_stripe('POST','/checkout/sessions',data);return {'id':x['id'],'url':x['url']}
@router.get('/invoices')
def invoices(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    sub=db.scalar(select(Subscription).where(Subscription.user_id==uid))
    if not sub or not sub.provider_customer_id:return []
    x=_stripe('GET','/invoices',{'customer':sub.provider_customer_id,'limit':'50'});return [{'id':i['id'],'status':i.get('status'),'amount_paid':i.get('amount_paid'),'currency':i.get('currency'),'created':i.get('created'),'hosted_invoice_url':i.get('hosted_invoice_url')} for i in x.get('data',[])]
from fastapi import Request
import hashlib,hmac,json,time
from uuid import uuid4
@router.post('/stripe-webhook')
async def stripe_webhook(request:Request,db:Session=Depends(get_db)):
    s=get_settings();payload=await request.body();sig=request.headers.get('stripe-signature','')
    if not s.stripe_webhook_secret:raise HTTPException(503,'Stripe webhook secret sozlanmagan.')
    try:
        parts=dict(x.split('=',1) for x in sig.split(',') if '=' in x);ts=parts['t'];v1=parts['v1'];expected=hmac.new(s.stripe_webhook_secret.encode(),ts.encode()+b'.'+payload,hashlib.sha256).hexdigest()
        if abs(time.time()-int(ts))>300 or not hmac.compare_digest(v1,expected):raise ValueError
        event=json.loads(payload)
    except Exception:raise HTTPException(400,'Stripe webhook imzosi yaroqsiz.')
    obj=event.get('data',{}).get('object',{});uid=obj.get('client_reference_id') or (obj.get('metadata') or {}).get('user_id')
    if event.get('type')=='checkout.session.completed' and uid:
        row=db.scalar(select(Subscription).where(Subscription.user_id==uid)) or Subscription(id=str(uuid4()),user_id=uid);db.add(row);row.provider_customer_id=obj.get('customer');row.provider_subscription_id=obj.get('subscription');row.plan=(obj.get('metadata') or {}).get('plan') or 'pro';row.status='active';db.commit()
    return {'received':True}


@router.get('/subscription')
def subscription(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    row=db.scalar(select(Subscription).where(Subscription.user_id==uid))
    return {'plan':row.plan if row else 'free','status':row.status if row else 'active','provider':'stripe' if row and row.provider_customer_id else None}

@router.get('/usage')
def usage(uid:str=Depends(current_user_id),db:Session=Depends(get_db)):
    from app.models.scan import ScanRecord
    from app.models.platform import ApiKey,MonitoringTarget
    scans=db.scalar(select(__import__('sqlalchemy').func.count()).select_from(ScanRecord).where(ScanRecord.user_id==uid)) or 0
    api_calls=sum(x.usage_count or 0 for x in db.scalars(select(ApiKey).where(ApiKey.user_id==uid)).all())
    monitors=db.scalar(select(__import__('sqlalchemy').func.count()).select_from(MonitoringTarget).where(MonitoringTarget.user_id==uid)) or 0
    sub=db.scalar(select(Subscription).where(Subscription.user_id==uid));plan=sub.plan if sub else 'free'
    limits={'free':{'scans':100,'api_calls':100,'monitors':3},'pro':{'scans':10000,'api_calls':50000,'monitors':100},'team':{'scans':50000,'api_calls':250000,'monitors':500}}.get(plan,{'scans':100,'api_calls':100,'monitors':3})
    return {'plan':plan,'usage':{'scans':scans,'api_calls':api_calls,'monitors':monitors},'limits':limits}
