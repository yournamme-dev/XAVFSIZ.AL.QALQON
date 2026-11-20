import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from app.core.exceptions import AppError


@dataclass(frozen=True, slots=True)
class NormalizedUrl:
    url: str
    scheme: str
    hostname: str
    port: int | None
    path: str


def normalize_url(raw: str, max_length: int = 2048) -> NormalizedUrl:
    value = raw.strip()
    if not value:
        raise AppError(422, "empty_url", "URL bo‘sh bo‘lishi mumkin emas.")
    if len(value) > max_length:
        raise AppError(422, "url_too_long", "URL ruxsat etilgan uzunlikdan oshdi.")

    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise AppError(422, "invalid_url", "URL formati yoki port qiymati noto‘g‘ri.") from exc

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise AppError(422, "unsupported_scheme", "Faqat http va https URL qabul qilinadi.")
    if parts.username is not None or parts.password is not None:
        raise AppError(422, "userinfo_not_allowed", "URL ichida login yoki parol qabul qilinmaydi.")

    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise AppError(422, "missing_hostname", "URL domeni topilmadi.")

    try:
        host_ascii = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise AppError(422, "invalid_hostname", "Domen nomi noto‘g‘ri.") from exc

    if len(host_ascii) > 253:
        raise AppError(422, "invalid_hostname", "Domen nomi juda uzun.")

    # IPv6 netloc must be enclosed in brackets when reconstructed.
    host_for_netloc = host_ascii
    try:
        if isinstance(ipaddress.ip_address(host_ascii), ipaddress.IPv6Address):
            host_for_netloc = f"[{host_ascii}]"
    except ValueError:
        pass

    netloc = host_for_netloc + (f":{port}" if port is not None else "")
    path = parts.path or "/"
    clean = urlunsplit((scheme, netloc, path, parts.query, ""))
    return NormalizedUrl(clean, scheme, host_ascii, port, path)


def is_private_or_local_host(host: str) -> bool:
    lowered = host.lower().rstrip(".")
    if lowered in {"localhost", "localhost.localdomain"} or lowered.endswith((".local", ".localhost")):
        return True
    try:
        ip = ipaddress.ip_address(lowered)
        return bool(
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        )
    except ValueError:
        return False
