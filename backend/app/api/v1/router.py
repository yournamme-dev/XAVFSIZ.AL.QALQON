from fastapi import APIRouter

from app.api.v1.assistant import router as assistant_router
from app.api.v1.health import router as health_router
from app.api.v1.auth import router as auth_router
from app.api.v1.teams import router as teams_router
from app.api.v1.monitoring import router as monitoring_router
from app.api.v1.threat_intel import router as threat_intel_router
from app.api.v1.billing import router as billing_router
from app.api.v1.platform import router as platform_router
from app.api.v1.scans import router as scans_router
from app.api.v1.malware import router as malware_router

api_router = APIRouter()
api_router.include_router(health_router)
api_router.include_router(scans_router)
api_router.include_router(malware_router)
api_router.include_router(assistant_router)

api_router.include_router(auth_router)
api_router.include_router(teams_router)
api_router.include_router(monitoring_router)
api_router.include_router(threat_intel_router)
api_router.include_router(billing_router)

api_router.include_router(platform_router)
