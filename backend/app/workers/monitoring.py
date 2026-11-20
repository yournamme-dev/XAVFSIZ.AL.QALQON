import logging, time
from datetime import datetime, timedelta, timezone
from sqlalchemy import select
from app.db.session import SessionLocal
from app.models.platform import MonitoringTarget
from app.repositories.scans import save_scan
from app.services.url_scan import scan_url_locally
from app.services.webhooks import dispatch
log=logging.getLogger('monitoring-worker')
def due(x,now): return x.enabled and (x.last_checked_at is None or x.last_checked_at+timedelta(minutes=x.interval_minutes)<=now)
def run_once():
    now=datetime.now(timezone.utc); checked=0
    with SessionLocal() as db:
        targets=db.scalars(select(MonitoringTarget).where(MonitoringTarget.enabled.is_(True))).all()
        for x in targets:
            if not due(x,now): continue
            try:
                result=scan_url_locally(x.target); save_scan(db,result,user_id=x.user_id,guest_session_id=x.guest_session_id); x.last_scan_id=result.scan_id;x.last_status=result.risk.level.value;x.last_checked_at=now;db.add(x);db.commit();
                if x.user_id and result.risk.level.value in {'high','critical'}:
                    try: dispatch(db,x.user_id,'monitoring.alert',{'target_id':x.id,'target':x.target,'scan_id':result.scan_id,'risk':result.risk.model_dump(mode='json')})
                    except Exception: log.exception('Monitoring alert webhook failed for %s',x.id)
                checked+=1
            except Exception:
                db.rollback();log.exception('Monitoring check failed for target %s',x.id)
    return checked
def main():
    logging.basicConfig(level=logging.INFO)
    while True:
        n=run_once();log.info('monitoring cycle complete: %s target(s)',n);time.sleep(60)
if __name__=='__main__':main()
