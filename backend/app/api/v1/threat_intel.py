from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, HttpUrl
from app.services.threat_intel import abuseipdb_ip,google_safe_browsing,provider_status,virustotal_hash
router=APIRouter(prefix='/threat-intel',tags=['threat-intelligence'])
class UrlReq(BaseModel): model_config=ConfigDict(extra='forbid'); url:HttpUrl
class IpReq(BaseModel): model_config=ConfigDict(extra='forbid'); ip:str=Field(pattern=r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$')
class HashReq(BaseModel): model_config=ConfigDict(extra='forbid'); sha256:str=Field(pattern=r'^[a-fA-F0-9]{64}$')
@router.get('/providers')
def providers(): return provider_status()
@router.post('/url')
def url_lookup(p:UrlReq):
    try:return google_safe_browsing(str(p.url))
    except Exception as e: raise HTTPException(502,f'Threat Intelligence provider xatosi: {type(e).__name__}')
@router.post('/hash')
def hash_lookup(p:HashReq):
    try:return virustotal_hash(p.sha256.lower())
    except Exception as e: raise HTTPException(502,f'Threat Intelligence provider xatosi: {type(e).__name__}')

@router.post('/ip')
def ip_lookup(p:IpReq):
    try:return abuseipdb_ip(p.ip)
    except Exception as e: raise HTTPException(502,f'Threat Intelligence provider xatosi: {type(e).__name__}')
