import hashlib,re,time
from uuid import uuid4

from app.domain.risk import assess_risk
from app.schemas.scan import Evidence,EvidenceStatus,ScanResponse

URGENT=("tezda","darhol","hozir","hoziroq","urgent","immediately","right now","act now","now","24 soat","bloklanadi","suspended","yakuniy ogohlantirish")
CREDENTIAL=("parol","password","login","login ma'lumot","credential","seed phrase","recovery phrase")
OTP=("otp","bir martalik kod","tasdiqlash kodi","verification code","6 xonali kod","6 digit code")
MONEY=("pul yubor","send money","send $","pay $","transfer","to'lov","payment","crypto","usdt","wallet","fee","deposit")
FINANCIAL=("karta","card","cvv","karta raqami","card number","bank rekvizit","bank details")
PRIZE=("yutdingiz","sovrin","lotereya","prize","winner","giveaway","bonus","reward","claim your reward","cash reward")
REMOTE=("anydesk","teamviewer","remote access","ekranni ulashing")
OFF_PLATFORM=("telegram","whatsapp","signal app","contact us on telegram","dm me","direct message")
SOCIAL_AUTHORITY=("administrator","admin","boshliq","rahbar","yordamchisi","manager","director","security team","it support")
URL_RE=re.compile(r"https?://[^\s<>]+",re.I)
EMAIL_RE=re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _ev(key,label,status,detail,weight=0):
    return Evidence(key=key,label=label,status=status,detail=detail,weight=weight)


def _hits(text,tokens):
    return [x for x in tokens if x in text]


def _fingerprint(text):
    return hashlib.sha256(text.encode("utf-8",errors="replace")).hexdigest()[:16]


def scan_message(text:str, scanner="message", sender="", subject="", headers="", attachment_name="", attachment_content_type="", attachment_size=None) -> ScanResponse:
    started=time.perf_counter()
    raw=" ".join(x for x in (subject,text) if x)
    low=raw.lower().replace("\u2019","'").replace("\u2018","'").replace("\u02bb","'").replace("\u02bc","'")
    ev=[]
    groups=[("urgency","Shoshiltirish/bosim",URGENT,12),("credentials","Maxfiy ma\u2019lumot so\u2018rovi",CREDENTIAL,30),("otp","OTP/tasdiqlash kodi so\u2018rovi",OTP,55),("money","Pul/to\u2018lov so\u2018rovi",MONEY,24),("financial","Karta yoki bank ma\u2019lumotlari so\u2018rovi",FINANCIAL,55),("prize","Sovrin/bonus va\u2019dasi",PRIZE,18),("remote","Masofaviy kirish so\u2018rovi",REMOTE,55)]
    for key,label,tokens,weight in groups:
        hits=_hits(low,tokens)
        cap=60 if key in {"otp","financial","remote"} else 45
        ev.append(_ev(key,label,EvidenceStatus.warning if hits else EvidenceStatus.ok,("Topildi: "+", ".join(hits[:5])) if hits else "Signal topilmadi.",min(cap,weight+(max(0,len(hits)-1)*4)) if hits else 0))
    off_hits=_hits(low,OFF_PLATFORM)
    ev.append(_ev("off_platform","Tashqi messenjerga yo\u2018naltirish",EvidenceStatus.warning if off_hits else EvidenceStatus.ok,("Topildi: "+", ".join(off_hits[:5])) if off_hits else "Signal topilmadi.",12 if off_hits else 0))
    social_hits=sorted(set(_hits(low,SOCIAL_AUTHORITY)+_hits(low,URGENT)+_hits(low,CREDENTIAL)+_hits(low,OTP)+off_hits))
    if social_hits:
        ev.append(_ev("social_engineering","Ijtimoiy muhandislik belgisi",EvidenceStatus.warning,"Ishonch yoki bosimga asoslangan signallar: "+", ".join(social_hits[:8]),15))
    urls=URL_RE.findall(raw)
    ev.append(_ev("embedded_urls","Xabardagi havolalar",EvidenceStatus.info if urls else EvidenceStatus.ok,f"{len(urls)} ta havola topildi; alohida URL Scanner bilan tekshirish tavsiya etiladi." if urls else "Havola topilmadi.",0))
    if sender:
        valid=bool(EMAIL_RE.match(sender.strip())) if "@" in sender else True
        ev.append(_ev("sender_format","Yuboruvchi formati",EvidenceStatus.ok if valid else EvidenceStatus.warning,"Format odatiy." if valid else "Yuboruvchi formati g\u2018ayrioddiy.",10 if not valid else 0))
    limitations=["Bu lokal heuristik tahlil; yuboruvchi shaxsi mustaqil tasdiqlanmagan.","Threat Intelligence va pochta provayderi reputatsiyasi ulanmagan."]
    if scanner == "email":
        if headers:
            header_names=sorted({line.split(":",1)[0].strip().lower() for line in headers.splitlines() if ":" in line})
            ev.append(_ev("email_headers","Email header signallari",EvidenceStatus.info,"Taqdim etilgan header maydonlari: "+", ".join(header_names[:20]) if header_names else "Header matni bor, tanilgan maydon topilmadi."))
        else:
            limitations.append("Email header ma’lumotlari taqdim etilmagan.")
        if attachment_name or attachment_content_type or attachment_size is not None:
            attachment_parts=[f"nomi={attachment_name}" if attachment_name else "",f"MIME={attachment_content_type}" if attachment_content_type else "",f"hajmi={attachment_size} bayt" if attachment_size is not None else ""]
            ev.append(_ev("attachment_metadata","Attachment metadata",EvidenceStatus.info,"; ".join(x for x in attachment_parts if x)))
        else:
            limitations.append("Attachment taqdim etilmagan.")
    risk=assess_risk(ev)
    fp=_fingerprint(raw)
    return ScanResponse(scan_id=str(uuid4()),scanner=scanner,target=f"content:{fp}",normalized_target=f"sha256:{fp}",risk=risk,summary_uz="Natija xabar tarkibidagi scam/phishing signallari asosida hisoblandi. Xavf belgisi aniqlanmagani obyekt 100% xavfsizligini kafolatlamaydi. Xom matn tarixga saqlanmaydi.",evidence=ev,recommendations=["Maxfiy kod, parol yoki karta ma\u2019lumotini xabar orqali bermang.","Yuboruvchini mustaqil rasmiy kanal orqali tasdiqlang.","Xabardagi havolalarni alohida URL Scanner orqali tekshiring."],limitations=limitations,duration_ms=round((time.perf_counter()-started)*1000,2))
