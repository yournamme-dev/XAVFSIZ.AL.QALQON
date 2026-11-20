import base64,hashlib,hmac,struct,time,urllib.parse,os
def random_base32():return base64.b32encode(os.urandom(20)).decode().rstrip('=')
def _code(secret,counter):
    key=base64.b32decode(secret+'='*(-len(secret)%8));msg=struct.pack('>Q',counter);d=hmac.new(key,msg,hashlib.sha1).digest();o=d[-1]&15;n=(struct.unpack('>I',d[o:o+4])[0]&0x7fffffff)%1000000;return f'{n:06d}'
def verify(secret,code,window=1):
    try:
        c=int(time.time())//30;return any(hmac.compare_digest(_code(secret,c+i),str(code)) for i in range(-window,window+1))
    except Exception:return False
def provisioning_uri(secret,email,issuer='XAVFSIZ DA QALQON'):
    label=urllib.parse.quote(f'{issuer}:{email}');q=urllib.parse.urlencode({'secret':secret,'issuer':issuer,'algorithm':'SHA1','digits':6,'period':30});return f'otpauth://totp/{label}?{q}'
