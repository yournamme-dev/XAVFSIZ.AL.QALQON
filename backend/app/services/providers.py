import base64, hashlib, hmac, json, socket, struct, urllib.parse
import httpx
from app.core.config import get_settings

def _openai(messages, max_tokens=700):
    s=get_settings()
    if not s.openai_api_key: return None
    body={'model':s.openai_model,'messages':messages,'temperature':0.1,'max_tokens':max_tokens}
    with httpx.Client(timeout=max(20,s.request_timeout_seconds)) as c:
        r=c.post('https://api.openai.com/v1/chat/completions',headers={'Authorization':f'Bearer {s.openai_api_key}'},json=body)
    r.raise_for_status(); return r.json()['choices'][0]['message']['content']

def ai_explain(scan:dict)->str|None:
    return _openai([{'role':'system','content':'You are a defensive cybersecurity assistant. Explain only the supplied evidence in Uzbek. Never invent facts or claim certainty.'},{'role':'user','content':json.dumps(scan,ensure_ascii=False)[:14000]}])

def vision_text(filename:str,data:bytes,content_type:str)->str|None:
    s=get_settings()
    if not s.openai_api_key:return None
    mime=content_type if content_type.startswith('image/') else 'image/png'
    uri=f'data:{mime};base64,'+base64.b64encode(data).decode()
    return _openai([{'role':'system','content':'Extract visible text from this image exactly enough for phishing/scam analysis. Return text only.'},{'role':'user','content':[{'type':'text','text':f'OCR for {filename}'},{'type':'image_url','image_url':{'url':uri}}]}],1200)

def clamav_scan(data:bytes)->dict:
    s=get_settings()
    if not s.clamav_host:return {'configured':False,'provider':'clamav'}
    sock=socket.create_connection((s.clamav_host,s.clamav_port),timeout=s.request_timeout_seconds)
    try:
        sock.sendall(b'zINSTREAM\0')
        for i in range(0,len(data),65536):
            chunk=data[i:i+65536]; sock.sendall(struct.pack('!I',len(chunk))+chunk)
        sock.sendall(struct.pack('!I',0)); resp=sock.recv(4096).decode(errors='replace').strip('\0\r\n')
    finally:sock.close()
    infected=' FOUND' in resp
    return {'configured':True,'provider':'clamav','infected':infected,'result':resp[:500]}

def yara_scan(data:bytes)->dict:
    s=get_settings()
    if not s.yara_rules_path:return {'configured':False,'provider':'yara'}
    try: import yara
    except ImportError:return {'configured':False,'provider':'yara','reason':'yara-python not installed'}
    rules=yara.compile(filepath=s.yara_rules_path); matches=rules.match(data=data,timeout=10)
    return {'configured':True,'provider':'yara','matches':[m.rule for m in matches[:50]],'matched':bool(matches)}

def sandbox_submit(filename:str,data:bytes)->dict:
    s=get_settings()
    if not s.sandbox_api_url or not s.sandbox_api_key:return {'configured':False,'provider':'sandbox'}
    # External isolated sandbox only: never execute untrusted samples in this web process.
    with httpx.Client(timeout=max(30,s.request_timeout_seconds)) as c:
        r=c.post(s.sandbox_api_url,headers={'Authorization':f'Bearer {s.sandbox_api_key}'},files={'file':(filename,data,'application/octet-stream')})
    r.raise_for_status(); out=r.json()
    return {'configured':True,'provider':'sandbox','submission':out}

def webhook_signature(secret:str,body:bytes)->str:return 'sha256='+hmac.new(secret.encode(),body,hashlib.sha256).hexdigest()
