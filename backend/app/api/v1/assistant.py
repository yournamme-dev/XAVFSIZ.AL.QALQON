from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.core.auth import optional_user_id
from app.repositories.scans import get_scan
from app.schemas.scan import AssistantExplainRequest, AssistantExplainResponse
from app.services.evidence_mapping import guidance_for, sources_for
from app.services.providers import ai_explain

router = APIRouter(prefix="/assistant", tags=["assistant"])

_SOURCE_CISA_PHISHING = {
    "title": "CISA - Phishing and Spoofing Tip Sheet",
    "url": "https://www.cisa.gov/sites/default/files/publications/phishing_and_spoofing_tip_sheet_2022_092022.pdf",
}
_SOURCE_MDNS = {
    "title": "MDN — Content-Security-Policy",
    "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy",
}
_SOURCE_HSTS = {
    "title": "MDN — Strict-Transport-Security",
    "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security",
}
_SOURCE_FRAME = {
    "title": "MDN — X-Frame-Options",
    "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options",
}


def _sources_for(evidence: list[dict]) -> list[dict[str, str]]:
    sources = []
    for item in evidence:
        key = item.get("key")
        source = {
            "csp": _SOURCE_MDNS,
            "content-security-policy": _SOURCE_MDNS,
            "strict_transport_security": _SOURCE_HSTS,
            "x-frame-options": _SOURCE_FRAME,
            "urgency": _SOURCE_CISA_PHISHING,
            "credentials": _SOURCE_CISA_PHISHING,
            "otp": _SOURCE_CISA_PHISHING,
            "embedded_urls": _SOURCE_CISA_PHISHING,
            "off_platform": _SOURCE_CISA_PHISHING,
        }.get(key)
        if source and source not in sources:
            sources.append(source)
    return sources


def _evidence_explanation(item: dict) -> str:
    key = item.get("key", "evidence")
    label = item.get("label", "Dalil")
    detail = item.get("detail", "")
    explanations = {
        "urgency": "Shoshiltirish foydalanuvchini tekshirmasdan harakat qilishga undashi mumkin.",
        "credentials": "Parol yoki login so‘rash hisob ma’lumotlarini oshkor qilish xavfini bildiradi.",
        "otp": "Bir martalik kodni so‘rash autentifikatsiya jarayonini chetlab o‘tishga urinish bo‘lishi mumkin.",
        "embedded_urls": "Xabarda havola borligi qayd etildi; havolaning o‘zi phishing ekanini tasdiqlamaydi.",
        "off_platform": "Boshqa messenjerga yo‘naltirish tekshiruv va rasmiy kanal nazoratini kamaytirishi mumkin.",
        "double_extension": "Ikki kengaytmali fayl nomi haqiqiy fayl turini yashirishga urinish bo‘lishi mumkin.",
        "content-security-policy": "CSP siyosati aniqlanmadi; resurs yuklanishini cheklash bo‘yicha himoya qatlami tekshirilmadi.",
        "strict_transport_security": "HSTS headeri aniqlanmadi; brauzerning keyingi ulanishlarni HTTPSga majburlashi tekshirilmadi.",
        "x-frame-options": "X-Frame-Options aniqlanmadi; sahifani frame ichida ko‘rsatishni cheklash qatlami tekshirilmadi.",
    }
    why = explanations.get(key, "Bu dalil skaner qaytargan mavjud signal sifatida qayd etildi; undan tashqari fakt tasdiqlanmadi.")
    if key == "embedded_urls":
        action = "Havolani bosmang; zarur bo‘lsa URL Scanner orqali alohida tekshiring."
    elif key in {"credentials", "otp"}:
        action = "Parol yoki kodni yubormang; xizmatga rasmiy kanal orqali mustaqil kiring."
    elif key in {"content-security-policy", "strict_transport_security", "x-frame-options"}:
        action = "Administrator header siyosatini rasmiy texnik hujjat asosida sozlab, qayta tekshirsin."
    elif key == "double_extension":
        action = "Faylni ochmang va ishonchli security solution bilan tekshiring."
    else:
        action = "Shoshilinch harakat qilmang va yuboruvchini mustaqil rasmiy kanal orqali tekshiring."
    source = _sources_for([item])
    source_text = f"{source[0]['title']}: {source[0]['url']}" if source else "Rasmiy manba tekshirilmagan."
    return (
        f"### Aniqlangan dalil\n{label}: {detail}\n\n"
        f"### Nima uchun xavfli\n{why}\n\n"
        "### Ehtimoliy ta’sir\nUshbu signal foydalanuvchini noto‘g‘ri harakatga, ma’lumot oshkor qilishga yoki web-himoya qatlamining susayishiga olib kelishi mumkin; bu aniq hujum sodir bo‘lganini bildirmaydi.\n\n"
        f"### Nima qilish kerak\n{action}\n\n"
        "### Texnik tuzatish\nFaqat mavjud dalilga mos chorani ko‘ring; skaner aniqlamagan texnik holat haqida xulosa berilmaydi.\n\n"
        f"### Rasmiy manba\n{source_text}"
    )


def _local_answer(row, evidence: list[dict]) -> str:
    risky = [item for item in evidence if item.get("status") in {"warning", "danger"}]
    informative = [item for item in evidence if item.get("status") == "info"]
    lines = [
        "### Umumiy xulosa",
        f"Risk Engine natijasi: {row.risk_score}/100 ({row.risk_level}), ishonch {row.confidence}%. AI bu qiymatlarni o‘zgartirmaydi.",
        "",
        "### Risk",
        f"Score: {row.risk_score}/100 | Level: {row.risk_level} | Confidence: {row.confidence}%",
        "",
        "### Aniqlangan dalillar",
    ]
    if risky:
        lines.extend([_evidence_explanation(item) for item in risky])
    elif informative:
        lines.append("Informatsion dalillar: " + "; ".join(f"{item.get('label')}: {item.get('detail')}" for item in informative))
    else:
        lines.append("Tekshirilgan mavjud mezonlar bo‘yicha xavf belgisi aniqlanmadi. Bu obyekt 100% xavfsiz degani emas.")
    lines.extend([
        "",
        "### Darhol bajariladigan choralar",
        " ".join(row.recommendations or ["Aniqlangan dalil bo‘yicha ehtiyot choralarini ko‘ring."]),
        "",
        "### Foydalanuvchi uchun tavsiyalar",
        "Maxfiy ma’lumotlarni yubormang va shubhali havolani bosmang; rasmiy kanal orqali mustaqil tasdiqlang.",
        "",
        "### Administrator / Developer uchun tavsiyalar",
        " ".join(row.recommendations or ["Skaner qaytargan dalillarni qayta tekshiring."]),
        "",
        "### Tekshiruv cheklovlari",
        " ".join(row.limitations or ["Qo‘shimcha reputatsiya yoki authenticated tekshiruv bajarilmagan."]),
    ])
    if any(item.get("key") in {"credentials", "otp", "double_extension"} for item in risky):
        lines.extend([
            "",
            "### Agar allaqachon ta’sirlangan bo‘lsangiz",
            "Credential dalili bo‘lsa: parolni rasmiy xizmat orqali almashtiring, faol sessiyalarni tekshiring va MFA/2FA yoqing. OTP dalili bo‘lsa, kodni boshqa hech kimga bermang. Fayl signali bo‘lsa, uni ochmang va karantinga oling.",
        ])
    return "\n".join(lines)


@router.post("/explain", response_model=AssistantExplainResponse)
def explain(
    payload: AssistantExplainRequest,
    db: Session = Depends(get_db),
    user_id: str | None = Depends(optional_user_id),
    x_guest_session: str | None = Header(None),
) -> AssistantExplainResponse:
    """Explain an existing scan using only persisted evidence and Risk Engine output."""
    row = get_scan(db, payload.scan_id, user_id, x_guest_session)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan topilmadi.")

    evidence = row.evidence or []
    risky = [item for item in evidence if item.get("status") in {"warning", "danger"}]
    answer = _local_answer(row, evidence)

    return AssistantExplainResponse(
        scan_id=row.id,
        answer_uz=answer,
        evidence_keys=[item.get("key", "") for item in risky if item.get("key")],
        disclaimer=(
            "Izoh faqat saqlangan Evidence va Risk Engine natijasiga tayangan. "
            "AI izohi mavjud dalillarga tayangan yordamchi izohdir; yakuniy xavfsizlik kafolati emas."
        ),
        sources=_sources_for(evidence),
    )


from pydantic import BaseModel, Field
class ChatIn(BaseModel):
    message: str = Field(min_length=1,max_length=6000)
    context: str = Field(default='',max_length=12000)

@router.post('/chat')
def chat(payload:ChatIn):
    """Defensive cyber assistant. Uses configured AI; deterministic safe fallback otherwise."""
    prompt={'question':payload.message,'context':payload.context}
    try:
        answer=ai_explain(prompt)
    except Exception:
        answer=None
    if not answer:
        answer=("AI provider konfiguratsiya qilinmagan. Savol qabul qilindi, lekin generativ javob uchun OPENAI_API_KEY kerak. "
                "Shubhali URL, xabar yoki fayl bo‘lsa Tekshirish modulida skan qiling; Evidence Layer natijasini AI yordamchi izohlashi mumkin.")
    return {'answer':answer,'provider':'openai' if answer and not answer.startswith('AI provider') else 'local-fallback','configured':bool(answer and not answer.startswith('AI provider'))}


# The functions below keep the existing endpoint contract while routing all
# explanation/source presentation through the shared evidence mapping layer.
def _sources_for(evidence: list[dict]) -> list[dict[str, str]]:
    return sources_for(evidence)


def _evidence_explanation(item: dict) -> str:
    mapped = guidance_for(item)
    source_text = "; ".join(
        f"{source['title']}: {source['url']}" for source in mapped["official_sources"]
    ) or "Rasmiy manba mavjud emas."
    return (
        f"### Aniqlangan dalil\n{mapped['title']}: {mapped['detail']}\n\n"
        f"### Nima uchun xavfli\n{mapped['explanation']}\n\n"
        "### Ehtimoliy ta’sir\nUshbu signal noto‘g‘ri harakatga, ma’lumot oshkor qilinishiga "
        "yoki himoya qatlamining susayishiga olib kelishi mumkin; bu aniq hujum sodir "
        "bo‘lganini bildirmaydi.\n\n"
        f"### Nima qilish kerak\n{mapped['recommendation']}\n\n"
        "### Texnik tuzatish\nFaqat mavjud dalilga mos chorani ko‘ring; skaner aniqlamagan "
        "texnik holat haqida xulosa berilmaydi.\n\n"
        f"### Rasmiy manba\n{source_text}"
    )


def _local_answer(row, evidence: list[dict]) -> str:
    risky = [item for item in evidence if item.get("status") in {"warning", "danger"}]
    informative = [item for item in evidence if item.get("status") == "info"]
    lines = [
        "### Umumiy xulosa",
        f"Risk Engine natijasi: {row.risk_score}/100 ({row.risk_level}), "
        f"ishonch {row.confidence}%. AI bu qiymatlarni o‘zgartirmaydi.",
        "",
        "### Risk",
        f"Score: {row.risk_score}/100 | Level: {row.risk_level} | Confidence: {row.confidence}%",
        "",
        "### Aniqlangan dalillar",
    ]
    if risky:
        lines.extend(_evidence_explanation(item) for item in risky)
    elif informative:
        lines.append(
            "Informatsion dalillar: "
            + "; ".join(f"{item.get('label')}: {item.get('detail')}" for item in informative)
        )
    else:
        lines.append(
            "Tekshirilgan mavjud mezonlar bo‘yicha xavf belgisi aniqlanmadi. "
            "Bu obyekt 100% xavfsiz degani emas."
        )
    lines.extend([
        "",
        "### Darhol bajariladigan choralar",
        " ".join(row.recommendations or ["Aniqlangan dalil bo‘yicha ehtiyot choralarini ko‘ring."]),
        "",
        "### Foydalanuvchi uchun tavsiyalar",
        "Maxfiy ma’lumotlarni yubormang va shubhali havolani bosmang; rasmiy kanal orqali mustaqil tasdiqlang.",
        "",
        "### Administrator / Developer uchun tavsiyalar",
        " ".join(row.recommendations or ["Skaner qaytargan dalillarni qayta tekshiring."]),
        "",
        "### Tekshiruv cheklovlari",
        " ".join(row.limitations or ["Qo‘shimcha reputatsiya yoki authenticated tekshiruv bajarilmagan."]),
    ])
    if any(item.get("key") in {"credentials", "otp", "double_extension"} for item in risky):
        lines.extend([
            "",
            "### Agar allaqachon ta’sirlangan bo‘lsangiz",
            "Credential dalili bo‘lsa: parolni rasmiy xizmat orqali almashtiring, faol sessiyalarni tekshiring va MFA/2FA yoqing. OTP dalili bo‘lsa, kodni boshqa hech kimga bermang. Fayl signali bo‘lsa, uni ochmang va karantinga oling.",
        ])
    return "\n".join(lines)
