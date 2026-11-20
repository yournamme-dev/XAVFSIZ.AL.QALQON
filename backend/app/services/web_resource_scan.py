import time
from uuid import uuid4

import httpx

from app.core.config import get_settings
from app.domain.risk import assess_risk
from app.schemas.scan import Evidence, EvidenceStatus, ScanResponse
from app.services.url_normalizer import normalize_url


def _ev(key: str, label: str, status: EvidenceStatus, detail: str, weight: int = 0) -> Evidence:
    return Evidence(key=key, label=label, status=status, detail=detail, weight=weight, source="passive-web-resource")


def scan_web_resource(raw_url: str) -> ScanResponse:
    started = time.perf_counter()
    settings = get_settings()
    normalized = normalize_url(raw_url, settings.max_url_length)
    evidence: list[Evidence] = []
    recommendations: list[str] = []
    limitations = [
        "Faqat foydalanuvchiga tegishli yoki tekshirishga ruxsat berilgan web-resurslarni tekshiring.",
        "Bu passiv tekshiruv bo‘lib, penetration test yoki exploit bajarilmaydi.",
        "Login, authenticated vulnerability scanning va barcha zaifliklarni aniqlash kafolatlanmaydi.",
    ]

    evidence.append(_ev(
        "https", "HTTPS",
        EvidenceStatus.ok if normalized.scheme == "https" else EvidenceStatus.warning,
        "HTTPS ishlatilmoqda." if normalized.scheme == "https" else "HTTP ishlatilmoqda; trafik shifrlanmagan bo‘lishi mumkin.",
        0 if normalized.scheme == "https" else 20,
    ))

    headers = {}
    status_code = None
    final_url = normalized.url
    redirect_count = 0
    request_error = None
    try:
        with httpx.Client(
            timeout=settings.request_timeout_seconds,
            follow_redirects=True,
            max_redirects=settings.max_redirects,
            headers={"User-Agent": "Xavfsiz-Qalqon-Passive-Check/1.0"},
        ) as client:
            with client.stream("GET", normalized.url) as response:
                status_code = response.status_code
                headers = {key.lower(): value for key, value in response.headers.items()}
                final_url = str(response.url)
                redirect_count = len(response.history)
    except (httpx.HTTPError, ValueError) as exc:
        request_error = type(exc).__name__

    if request_error:
        evidence.append(_ev("http_response", "HTTP javobi", EvidenceStatus.unknown, f"Passiv HTTP so‘rovi bajarilmadi: {request_error}."))
        evidence.append(_ev("dns", "DNS", EvidenceStatus.unknown, "Host DNS orqali yechilgani tasdiqlanmadi."))
        evidence.append(_ev("tls", "TLS", EvidenceStatus.unknown, "TLS holati response olinmagani sababli tekshirilmadi."))
        limitations.append("Resursdan HTTP javobi olinmadi; header va redirect signallari tekshirilmadi.")
    else:
        status_weight = 12 if status_code is not None and status_code >= 400 else 0
        evidence.append(_ev(
            "http_response", "HTTP javobi",
            EvidenceStatus.warning if status_weight else EvidenceStatus.ok,
            f"HTTP status: {status_code}.", status_weight,
        ))
        evidence.append(_ev("dns", "DNS", EvidenceStatus.info, "Host DNS orqali yechildi va HTTP javobi olindi."))
        evidence.append(_ev(
            "tls", "TLS",
            EvidenceStatus.ok if normalized.scheme == "https" else EvidenceStatus.info,
            "HTTPS so‘rovi TLS verifikatsiyasi bilan bajarildi." if normalized.scheme == "https" else "HTTP bo‘lgani uchun TLS ishlatilmadi.",
        ))
        evidence.append(_ev(
            "redirect", "Redirect",
            EvidenceStatus.info,
            f"{redirect_count} ta redirect; yakuniy URL: {final_url}.",
        ))

        required_headers = {
            "content-security-policy": ("Content-Security-Policy", 12),
            "x-content-type-options": ("X-Content-Type-Options", 8),
            "x-frame-options": ("X-Frame-Options", 8),
            "referrer-policy": ("Referrer-Policy", 5),
        }
        for key, (label, weight) in required_headers.items():
            present = bool(headers.get(key))
            evidence.append(_ev(
                key, label,
                EvidenceStatus.ok if present else EvidenceStatus.warning,
                f"{label} headeri mavjud." if present else f"{label} headeri aniqlanmadi.",
                0 if present else weight,
            ))
            if not present:
                recommendations.append(f"{label} headerini sozlashni ko‘rib chiqing.")

        if normalized.scheme == "https":
            hsts = bool(headers.get("strict-transport-security"))
            evidence.append(_ev(
                "strict_transport_security", "Strict-Transport-Security",
                EvidenceStatus.ok if hsts else EvidenceStatus.warning,
                "HSTS headeri mavjud." if hsts else "HSTS headeri aniqlanmadi.",
                0 if hsts else 10,
            ))
            if not hsts:
                recommendations.append("HTTPS bilan birga Strict-Transport-Security headerini sozlashni ko‘rib chiqing.")
        else:
            evidence.append(_ev("strict_transport_security", "Strict-Transport-Security", EvidenceStatus.info, "HTTP resursida HSTS tekshirilmaydi."))

        if redirect_count:
            recommendations.append("Redirectlar yakuniy manzilga mosligini va HTTPSga o‘tishini tekshiring.")

    if not recommendations:
        recommendations.append("Tekshirilgan passiv xavfsizlik mezonlari bo‘yicha xavf belgisi aniqlanmadi; bu 100% xavfsizlik kafolati emas.")

    risk = assess_risk(evidence)
    summary = "Web-resurs passiv HTTP javobi, security headers, redirect, TLS va DNS signallari asosida tekshirildi; bu penetration test emas."
    return ScanResponse(
        scan_id=str(uuid4()), scanner="web-resource", target=raw_url, normalized_target=normalized.url,
        risk=risk, summary_uz=summary, evidence=evidence, recommendations=recommendations,
        limitations=limitations, duration_ms=round((time.perf_counter() - started) * 1000, 2),
    )
