import re
import time
from urllib.parse import unquote
from uuid import uuid4

from app.core.config import get_settings
from app.domain.risk import assess_risk
from app.schemas.scan import Evidence, EvidenceStatus, ScanResponse
from app.services.url_normalizer import is_private_or_local_host, normalize_url


SUSPICIOUS_TOKENS = (
    "verify", "verification", "secure-login", "account-update",
    "wallet", "recovery", "password-reset", "signin-check",
)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy"}
BRAND_LURES = ("paypal", "microsoft", "apple", "google", "amazon", "netflix", "telegram", "instagram")


def _ev(key: str, label: str, status: EvidenceStatus, detail: str, weight: int = 0) -> Evidence:
    return Evidence(key=key, label=label, status=status, detail=detail, weight=weight)


def scan_url_locally(raw_url: str) -> ScanResponse:
    started = time.perf_counter()
    settings = get_settings()
    normalized = normalize_url(raw_url, settings.max_url_length)
    evidence: list[Evidence] = []

    evidence.append(_ev(
        "https", "HTTPS",
        EvidenceStatus.ok if normalized.scheme == "https" else EvidenceStatus.warning,
        "HTTPS ishlatilmoqda." if normalized.scheme == "https" else "HTTP trafik shifrlanmagan bo\u2018lishi mumkin.",
        0 if normalized.scheme == "https" else 20,
    ))

    private = is_private_or_local_host(normalized.hostname)
    evidence.append(_ev(
        "scope", "Manzil turi", EvidenceStatus.warning if private else EvidenceStatus.info,
        "Lokal/private manzil. Tarmoq so\u2018rovlari bloklanadi." if private else "Ommaviy host nomi.",
        5 if private else 0,
    ))

    hostname = normalized.hostname
    token_hits = [token for token in SUSPICIOUS_TOKENS if token in hostname or token in normalized.path.lower()]
    evidence.append(_ev(
        "lure_tokens", "Shubhali kalit so\u2018zlar", EvidenceStatus.warning if token_hits else EvidenceStatus.ok,
        f"Topildi: {', '.join(token_hits)}" if token_hits else "Keng tarqalgan lure tokenlari topilmadi.",
        min(35, 12 * len(token_hits)),
    ))

    shortener = hostname in SHORTENERS
    evidence.append(_ev(
        "shortener", "Qisqartirilgan havola", EvidenceStatus.warning if shortener else EvidenceStatus.ok,
        "URL qisqartirish xizmati yakuniy manzilni yashirishi mumkin." if shortener else "Mashhur URL shortener aniqlanmadi.",
        18 if shortener else 0,
    ))

    labels = hostname.split(".")
    many_subdomains = len(labels) > 5
    evidence.append(_ev(
        "subdomains", "Subdomain murakkabligi", EvidenceStatus.warning if many_subdomains else EvidenceStatus.ok,
        f"{len(labels)} ta domen qismi aniqlandi.", 10 if many_subdomains else 0,
    ))

    punycode = "xn--" in hostname
    evidence.append(_ev(
        "idn", "IDN/Punycode", EvidenceStatus.warning if punycode else EvidenceStatus.ok,
        "Punycode domen: vizual o\u2018xshashlikni qo\u2018lda tekshiring." if punycode else "Punycode belgisi yo\u2018q.",
        20 if punycode else 0,
    ))

    decoded_path = unquote(normalized.path).lower()
    encoded = decoded_path != normalized.path.lower() or bool(re.search(r"%[0-9a-fA-F]{2}", normalized.url))
    evidence.append(_ev(
        "encoding", "URL kodlanishi", EvidenceStatus.info if encoded else EvidenceStatus.ok,
        "Kodlangan belgilar mavjud; bu o\u2018zi xavf isboti emas." if encoded else "G\u2018ayrioddiy kodlash topilmadi.",
    ))

    brand_hits = [brand for brand in BRAND_LURES if brand in hostname]
    official_brand_domain = any(hostname == f"{brand}.com" or hostname.endswith(f".{brand}.com") for brand in brand_hits)
    if brand_hits and not official_brand_domain:
        evidence.append(_ev(
            "brand_lure", "Brend nomidan foydalanish", EvidenceStatus.warning,
            f"Domen ichida brendga o\u2018xshash token: {', '.join(brand_hits)}.", 18,
        ))
    else:
        evidence.append(_ev(
            "brand_lure", "Brend nomidan foydalanish", EvidenceStatus.ok,
            "Aniq brend-lure signali topilmadi.",
        ))

    risk = assess_risk(evidence)
    recommendations = [
        "Login yoki karta ma\u2019lumotlarini kiritishdan oldin domenni mustaqil tekshiring.",
        "Shubhali havolani yuborgan shaxs yoki tashkilotni boshqa kanal orqali tasdiqlang.",
    ]
    if risk.score < 25:
        recommendations = ["Hozirgi lokal signallar past risk ko\u2018rsatdi, ammo bu xavfsizlik kafolati emas."] + recommendations

    return ScanResponse(
        scan_id=str(uuid4()),
        target=raw_url,
        normalized_target=normalized.url,
        risk=risk,
        summary_uz="Natija lokal URL signallari va Risk Engine asosida hisoblandi. AI hukm chiqarmaydi; keyinchalik dalillarni tushuntiradi.",
        evidence=evidence,
        recommendations=recommendations,
        limitations=[
            "Threat Intelligence hali ulanmagan.",
            "DNS/TLS/redirect tarmoq tekshiruvlari bu bosqichda bajarilmaydi.",
            "Natija malware yoki phishing yo\u2018qligini kafolatlamaydi.",
        ],
        duration_ms=round((time.perf_counter() - started) * 1000, 2),
    )
