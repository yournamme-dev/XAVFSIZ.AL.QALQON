"""Evidence-to-explanation mapping shared by the assistant presentation layer."""

from __future__ import annotations


_CISA = {
    "title": "CISA — Avoid Phishing Scams",
    "url": "https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf",
}
_MDN_CSP = {
    "title": "MDN — Content-Security-Policy",
    "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy",
}
_MDN_HSTS = {
    "title": "MDN — Strict-Transport-Security",
    "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security",
}
_MDN_FRAME = {
    "title": "MDN — X-Frame-Options",
    "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options",
}


EVIDENCE_GUIDANCE: dict[str, dict] = {
    "urgency": {"explanation": "Shoshiltirish foydalanuvchini tekshirmasdan harakat qilishga undashi mumkin.", "recommendation": "Shoshilinch talabni mustaqil rasmiy kanal orqali tekshiring.", "sources": [_CISA]},
    "credentials": {"explanation": "Login yoki parol so‘rash maxfiy hisob ma’lumotlarini oshkor qilish xavfini bildiradi.", "recommendation": "Login, parol yoki maxfiy ma’lumotni xabar orqali yubormang.", "sources": [_CISA]},
    "otp": {"explanation": "OTP yoki tasdiqlash kodini so‘rash autentifikatsiya jarayonidan foydalanishga urinish bo‘lishi mumkin.", "recommendation": "OTP/tasdiqlash kodini hech kimga bermang.", "sources": [_CISA]},
    "social_engineering": {"explanation": "Ijtimoiy muhandislik belgisi ishonch, bosim yoki vakolat taassuroti orqali amal qildirishga urinayotganini ko‘rsatadi.", "recommendation": "Yuboruvchini mustaqil rasmiy kanal orqali tasdiqlang va shoshilmasdan qaror qiling.", "sources": [_CISA]},
    "off_platform": {"explanation": "Tashqi kanalga o‘tkazish rasmiy tekshiruv va nazoratni kamaytirishi mumkin.", "recommendation": "Suhbatni noma’lum messenjerga ko‘chirmang; rasmiy aloqa kanalidan foydalaning.", "sources": [_CISA]},
    "embedded_urls": {"explanation": "Xabarda URL borligi qayd etildi; URL mavjudligi o‘z-o‘zidan phishing ekanini tasdiqlamaydi.", "recommendation": "Havolani bosishdan oldin URL Scanner orqali alohida tekshiring.", "sources": [_CISA]},
    "lure_tokens": {"explanation": "URL yo‘li yoki query qismidagi shubhali tokenlar foydalanuvchini login, tasdiqlash yoki boshqa amalni bajarishga jalb qilishi mumkin.", "recommendation": "Domen va URL yo‘lini tekshiring; rasmiy manzilni qo‘lda kiriting.", "sources": [_CISA]},
    "shortener": {"explanation": "Qisqartirilgan URL haqiqiy manzilni yashiradi va havolani oldindan baholashni qiyinlashtiradi.", "recommendation": "Qisqartirilgan havolani ochishdan oldin uning haqiqiy manzilini tekshiring.", "sources": [_CISA]},
    "subdomains": {"explanation": "Ko‘p subdomainli manzil asosiy domenni yashirishi yoki ishonch taassurotini kuchaytirishi mumkin.", "recommendation": "Haqiqiy registrable domen qismini alohida tekshiring.", "sources": [_CISA]},
    "idn": {"explanation": "Punycode/IDN yozuvi o‘xshash Unicode belgilaridan foydalanib domenni taqlid qilishi mumkin.", "recommendation": "Domen yozilishini tekshiring va rasmiy manzilni qo‘lda kiriting.", "sources": [_CISA]},
    "brand_lure": {"explanation": "Brend nomining boshqa domen bilan birga ishlatilishi ishonchli tashkilotga taqlid qilishga urinishi mumkin.", "recommendation": "Brendning rasmiy domenini mustaqil topib, havolani u bilan solishtiring.", "sources": [_CISA]},
    "https": {"explanation": "HTTPS mavjudligi transport shifrlanishini ko‘rsatadi, lekin saytning o‘zi ishonchli ekanini kafolatlamaydi.", "recommendation": "HTTPS bilan birga domen va boshqa evidence’larni ham tekshiring.", "sources": []},
    "scope": {"explanation": "Private yoki local manzil internetdagi umumiy xizmat emas; uning xavfsizligi alohida ruxsat va muhitga bog‘liq.", "recommendation": "Faqat o‘zingizga tegishli yoki tekshirishga ruxsat berilgan resursni tahlil qiling.", "sources": []},
    "extension": {"explanation": "Bajariluvchi yoki xavfli kengaytma fayl ishga tushirilganda zararli amal bajarishi mumkin.", "recommendation": "Faylni ochmang va manbasini mustaqil tekshiring.", "sources": [_CISA]},
    "double_extension": {"explanation": "Ikki kengaytmali nom haqiqiy fayl turini yashirishga urinish bo‘lishi mumkin.", "recommendation": "Faylni ishga tushirmang; haqiqiy kengaytmasini tekshiring.", "sources": [_CISA]},
    "magic": {"explanation": "Fayl signaturasi kengaytma va haqiqiy fayl turi mosligini baholashga yordam beradi.", "recommendation": "Signatura va kengaytma mos kelmasa, faylni ochmang.", "sources": []},
    "csp": {"explanation": "CSP mavjud emasligi brauzer resurs yuklanishini cheklovchi himoya qatlamining tekshirilmaganini bildiradi.", "recommendation": "Administrator CSP siyosatini rasmiy texnik hujjat asosida sozlashi kerak.", "sources": [_MDN_CSP]},
    "content-security-policy": {"explanation": "CSP headeri aniqlanmadi; resurs yuklanishini cheklash siyosati mavjudligi tasdiqlanmadi.", "recommendation": "Administrator CSP headerini sozlashi va qayta tekshirishi kerak.", "sources": [_MDN_CSP]},
    "strict_transport_security": {"explanation": "HSTS aniqlanmadi; brauzerning keyingi ulanishlarni HTTPS orqali bajarishga majburlashi tasdiqlanmadi.", "recommendation": "Administrator HTTPS konfiguratsiyasini tekshirib, HSTS siyosatini rasmiy hujjat asosida sozlashi kerak.", "sources": [_MDN_HSTS]},
    "x-frame-options": {"explanation": "X-Frame-Options aniqlanmadi; sahifani frame ichida ko‘rsatishni cheklash qatlami tasdiqlanmadi.", "recommendation": "Administrator X-Frame-Options yoki mos CSP frame-ancestors siyosatini sozlashi kerak.", "sources": [_MDN_FRAME]},
    "http_response": {"explanation": "Passiv HTTP javobi olinmagani response, header va redirect holatini tasdiqlashga imkon bermadi.", "recommendation": "Resurs egasi serverga kirish va HTTP javobini tekshirishi kerak.", "sources": []},
    "dns": {"explanation": "DNS holati tasdiqlanmagani host nomining tarmoqqa yechilishi haqida xulosa berishga imkon bermaydi.", "recommendation": "DNS konfiguratsiyasini resurs egasi tomonidan tekshiring.", "sources": []},
    "tls": {"explanation": "TLS holati response olinmagani sababli to‘liq tekshirilmagan.", "recommendation": "HTTPS sertifikati va TLS konfiguratsiyasini resurs egasi alohida tekshirishi kerak.", "sources": []},
    "redirect": {"explanation": "Redirect zanjiri foydalanuvchini kutilmagan yakuniy manzilga olib borishi mumkin.", "recommendation": "Yakuniy URL va redirect zanjirini tekshirmasdan ma’lumot kiritmang.", "sources": []},
}


def guidance_for(item: dict) -> dict:
    key = item.get("key", "")
    base = EVIDENCE_GUIDANCE.get(key, {})
    return {
        "key": key,
        "title": item.get("label", "Dalil"),
        "status": item.get("status", "unknown"),
        "detail": item.get("detail", ""),
        "weight": item.get("weight", 0),
        "explanation": base.get("explanation", "Bu dalil skaner qaytargan mavjud signal sifatida qayd etildi; qo‘shimcha fakt tasdiqlanmadi."),
        "recommendation": base.get("recommendation", "Skaner qaytargan dalilni mustaqil rasmiy kanal orqali tekshiring."),
        "official_sources": base.get("sources", []),
    }


def guidance_for_all(evidence: list[dict]) -> list[dict]:
    return [guidance_for(item) for item in evidence]


def sources_for(evidence: list[dict]) -> list[dict[str, str]]:
    result = []
    for item in guidance_for_all(evidence):
        for source in item["official_sources"]:
            if source not in result:
                result.append(source)
    return result
