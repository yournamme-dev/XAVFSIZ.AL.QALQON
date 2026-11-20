import base64, hashlib
import httpx
from app.core.config import get_settings

def provider_status():
    s=get_settings(); return {'virustotal':bool(s.virustotal_api_key),'google_safe_browsing':bool(s.google_safe_browsing_api_key),'abuseipdb':bool(s.abuseipdb_api_key),'openai':bool(s.openai_api_key)}

def virustotal_hash(sha256:str)->dict:
    key=get_settings().virustotal_api_key
    if not key: return {'configured':False,'provider':'virustotal'}
    with httpx.Client(timeout=get_settings().request_timeout_seconds) as c:
        r=c.get(f'https://www.virustotal.com/api/v3/files/{sha256}',headers={'x-apikey':key})
    if r.status_code==404:return {'configured':True,'found':False,'provider':'virustotal'}
    r.raise_for_status(); stats=r.json().get('data',{}).get('attributes',{}).get('last_analysis_stats',{})
    return {'configured':True,'found':True,'provider':'virustotal','stats':stats}

def google_safe_browsing(url:str)->dict:
    key=get_settings().google_safe_browsing_api_key
    if not key:return {'configured':False,'provider':'google-safe-browsing'}
    body={'client':{'clientId':'xavfsiz-da-qalqon','clientVersion':'1.0.0'},'threatInfo':{'threatTypes':['MALWARE','SOCIAL_ENGINEERING','UNWANTED_SOFTWARE'],'platformTypes':['ANY_PLATFORM'],'threatEntryTypes':['URL'],'threatEntries':[{'url':url}]}}
    with httpx.Client(timeout=get_settings().request_timeout_seconds) as c:r=c.post(f'https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}',json=body)
    r.raise_for_status(); matches=r.json().get('matches',[])
    return {'configured':True,'provider':'google-safe-browsing','threat':bool(matches),'matches':matches[:10]}


def abuseipdb_ip(ip: str) -> dict:
    key=get_settings().abuseipdb_api_key
    if not key:return {'configured':False,'provider':'abuseipdb'}
    with httpx.Client(timeout=get_settings().request_timeout_seconds) as c:
        r=c.get('https://api.abuseipdb.com/api/v2/check',headers={'Key':key,'Accept':'application/json'},params={'ipAddress':ip,'maxAgeInDays':90})
    r.raise_for_status(); data=r.json().get('data',{})
    return {'configured':True,'provider':'abuseipdb','ip':data.get('ipAddress',ip),'abuse_confidence_score':data.get('abuseConfidenceScore'),'country_code':data.get('countryCode'),'usage_type':data.get('usageType'),'isp':data.get('isp'),'total_reports':data.get('totalReports')}
