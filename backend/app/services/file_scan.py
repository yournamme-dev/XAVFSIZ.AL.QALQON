import hashlib
import io
import re
import struct
import time
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from uuid import uuid4

from app.domain.risk import assess_risk
from app.schemas.scan import Evidence, EvidenceStatus, ScanResponse
from app.services.content_scan import scan_message
from app.services.providers import vision_text, clamav_scan, yara_scan

MAX_FILE = 20 * 1024 * 1024
MAX_DOCUMENT_TEXT = 50_000
MAX_ARCHIVE_ENTRIES = 1_000
MAX_ARCHIVE_ENTRY_SIZE = 10 * 1024 * 1024
MAX_ARCHIVE_TOTAL_SIZE = 50 * 1024 * 1024
MAX_ARCHIVE_COMPRESSION_RATIO = 100
ARCHIVE_GUARD_TIMEOUT_SECONDS = 1.0
DANGEROUS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".js", ".vbs", ".jar", ".msi", ".apk"}
MAGICS = [(b"MZ", "Windows executable"), (b"PK\x03\x04", "ZIP/Office/APK container"), (b"%PDF", "PDF"), (b"\x89PNG", "PNG image"), (b"\xff\xd8\xff", "JPEG image")]
MIME_BY_EXTENSION = {
    ".pdf": {"application/pdf"},
    ".docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    ".txt": {"text/plain"},
    ".md": {"text/markdown", "text/plain"},
    ".csv": {"text/csv", "text/plain"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".webp": {"image/webp"},
    ".zip": {"application/zip", "application/x-zip-compressed"},
    ".apk": {"application/vnd.android.package-archive", "application/zip"},
    ".exe": {"application/vnd.microsoft.portable-executable", "application/x-msdownload", "application/octet-stream"},
    ".dll": {"application/vnd.microsoft.portable-executable", "application/x-msdownload", "application/octet-stream"},
}
MIME_BY_MAGIC = {
    "PDF": {"application/pdf"},
    "ZIP/Office/APK container": {"application/zip", "application/x-zip-compressed", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/vnd.android.package-archive"},
    "PNG image": {"image/png"},
    "JPEG image": {"image/jpeg"},
    "Windows executable": {"application/vnd.microsoft.portable-executable", "application/x-msdownload", "application/octet-stream"},
}


def _ev(k, l, s, d, w=0, source="static-file-analysis"):
    return Evidence(key=k, label=l, status=s, detail=d, weight=w, source=source)


def _archive_entry_is_unsafe(name: str, info: zipfile.ZipInfo) -> bool:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:/", normalized):
        return True
    if any(part == ".." for part in normalized.split("/")):
        return True
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == 0o120000


def _archive_safety_issues(data: bytes) -> list[str]:
    """Inspect ZIP metadata without extracting or writing any archive entry."""
    started = time.perf_counter()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                return [f"entry_count>{MAX_ARCHIVE_ENTRIES}"]
            total_size = 0
            ratio_exceeded = False
            for info in infos:
                if time.perf_counter() - started > ARCHIVE_GUARD_TIMEOUT_SECONDS:
                    return ["archive_guard_timeout"]
                if _archive_entry_is_unsafe(info.filename, info):
                    return [f"unsafe_entry_path:{info.filename[:160]}"]
                if info.file_size > MAX_ARCHIVE_ENTRY_SIZE:
                    return [f"entry_size>{MAX_ARCHIVE_ENTRY_SIZE}"]
                total_size += info.file_size
                if total_size > MAX_ARCHIVE_TOTAL_SIZE:
                    return [f"total_uncompressed_size>{MAX_ARCHIVE_TOTAL_SIZE}"]
                if info.compress_size == 0 and info.file_size:
                    ratio_exceeded = True
                if info.compress_size and info.file_size / info.compress_size > MAX_ARCHIVE_COMPRESSION_RATIO:
                    ratio_exceeded = True
            if ratio_exceeded:
                return ["compression_ratio_exceeded"]
    except (zipfile.BadZipFile, EOFError, OSError):
        return ["invalid_archive"]
    return []


def _mime_mismatch(filename: str, content_type: str, magic: str) -> str | None:
    declared = (content_type or "").split(";", 1)[0].strip().lower()
    if not declared:
        return None
    ext = Path(filename).suffix.lower()
    expected = MIME_BY_EXTENSION.get(ext, set())
    magic_expected = MIME_BY_MAGIC.get(magic, set())
    if expected and declared not in expected:
        return f"MIME {declared} kengaytma {ext or 'yo‘q'} bilan mos emas."
    if magic_expected and declared not in magic_expected:
        return f"MIME {declared} fayl signaturasi ({magic}) bilan mos emas."
    return None


def _embedded_indicators(data: bytes) -> list[str]:
    texts = [data.decode("latin-1", errors="ignore")]
    if len(data) <= MAX_FILE:
        texts.append(data.decode("utf-16le", errors="ignore"))
    found = []
    pattern = re.compile(r"https?://[^\s\"'<>]{3,200}|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:/[^\s\"'<>]*)?")
    for text in texts:
        for value in pattern.findall(text):
            if value not in found:
                found.append(value)
            if len(found) >= 20:
                return found
    return found


def _apk_static_analysis(data: bytes) -> tuple[list[Evidence], list[str], list[str]]:
    evidence, recommendations, limitations = [], [], []
    if not zipfile.is_zipfile(io.BytesIO(data)):
        evidence.append(_ev("apk_structure", "APK tuzilmasi", EvidenceStatus.warning, "APK ZIP konteyneri sifatida o‘qilmadi.", 25, source="apk-static-analysis"))
        limitations.append("APK tuzilmasi noto‘g‘ri yoki buzilgan; manifest tahlili bajarilmadi.")
        return evidence, recommendations, limitations
    issues = _archive_safety_issues(data)
    if issues:
        evidence.append(_ev("apk_archive_safety", "APK arxiv xavfsizligi", EvidenceStatus.danger, "; ".join(issues), 60, source="apk-static-analysis"))
        limitations.append("APK mazmuni arxiv xavfsizlik chegarasi sababli o‘qilmadi.")
        return evidence, recommendations, limitations
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = {info.filename for info in archive.infolist()}
            if "AndroidManifest.xml" not in names:
                evidence.append(_ev("apk_manifest", "AndroidManifest.xml", EvidenceStatus.warning, "APK ichida manifest topilmadi.", 30, source="apk-static-analysis"))
                limitations.append("Android manifest mavjud emas yoki standart nomda emas.")
                return evidence, recommendations, limitations
            manifest = archive.read("AndroidManifest.xml")
            manifest_text = manifest.decode("utf-8", errors="ignore") if manifest.lstrip().startswith(b"<") else ""
            if manifest_text:
                root = ET.fromstring(manifest_text)
                android_ns = "{http://schemas.android.com/apk/res/android}"
                package = root.attrib.get("package", "")
                app = root.find("application")
                app_label = app.attrib.get(android_ns + "label", "") if app is not None else ""
                permissions = [
                    item.attrib.get(android_ns + "name", "")
                    for item in root.findall("uses-permission")
                    if item.attrib.get(android_ns + "name")
                ]
                detail = "; ".join(filter(None, [f"package={package}", f"application={app_label}", f"permissions={len(permissions)}"]))
                evidence.append(_ev("apk_manifest", "Android manifest", EvidenceStatus.ok, detail or "Manifest o‘qildi.", source="apk-static-analysis"))
                if package:
                    evidence.append(_ev("apk_package", "Package nomi", EvidenceStatus.info, package, source="apk-static-analysis"))
                if permissions:
                    evidence.append(_ev("apk_permissions", "Android ruxsatlari", EvidenceStatus.info, ", ".join(permissions)[:900], source="apk-static-analysis"))
                suspicious = [p for p in permissions if any(token in p.lower() for token in ("install", "delete", "sms", "accessibility", "device_admin", "record_audio", "camera", "location", "contacts"))]
                if suspicious:
                    evidence.append(_ev("apk_suspicious_permissions", "Shubhali Android ruxsatlari", EvidenceStatus.warning, ", ".join(suspicious)[:900], 25, source="apk-static-analysis"))
                    recommendations.append("APK ruxsatlarini ilovaning vazifasi bilan solishtiring; ortiqcha SMS, accessibility yoki admin ruxsatlarini bermang.")
            else:
                strings = _axml_strings(manifest)
                binary_meta = _axml_manifest_metadata(manifest)
                evidence.append(_ev("apk_manifest", "Android manifest", EvidenceStatus.info, "Binary AXML manifest aniqlandi; string pool statik o‘qildi.", source="apk-static-analysis"))
                package = binary_meta.get("package", "")
                app_label = binary_meta.get("application", "")
                perms = binary_meta.get("permissions", []) or [value for value in strings if value.startswith("android.permission.")]
                if package:
                    evidence.append(_ev("apk_package", "Package nomi", EvidenceStatus.info, package, source="apk-static-analysis"))
                if app_label:
                    evidence.append(_ev("apk_application", "Application metadata", EvidenceStatus.info, app_label, source="apk-static-analysis"))
                if perms:
                    evidence.append(_ev("apk_permissions", "Android ruxsatlari", EvidenceStatus.info, ", ".join(perms)[:900], source="apk-static-analysis"))
                else:
                    limitations.append("Binary AXML manifestda ruxsat nomlari to‘liq ajratilmadi.")
            certs = [name for name in names if name.upper().startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))]
            if certs:
                evidence.append(_ev("apk_signing_metadata", "APK signing metadata", EvidenceStatus.info, ", ".join(certs)[:900], source="apk-static-analysis"))
            else:
                evidence.append(_ev("apk_signing_metadata", "APK signing metadata", EvidenceStatus.unknown, "Signing metadata topilmadi.", source="apk-static-analysis"))
                limitations.append("APK imzosi kriptografik jihatdan verifikatsiya qilinmadi.")
            embedded = []
            scan_started = time.perf_counter()
            for info in archive.infolist():
                if time.perf_counter() - scan_started > ARCHIVE_GUARD_TIMEOUT_SECONDS:
                    limitations.append("APK ichki fayllari tahlili vaqt chegarasiga yetdi.")
                    break
                embedded.extend(_embedded_indicators(archive.read(info.filename)))
                if len(embedded) >= 20:
                    break
            embedded = list(dict.fromkeys(embedded))
            if embedded:
                evidence.append(_ev("apk_embedded_urls", "APK ichidagi URL/domenlar", EvidenceStatus.warning, ", ".join(embedded)[:900], 20, source="apk-static-analysis"))
                recommendations.append("APK ichidagi domenlarni mustaqil tekshiring va noma’lum serverlarga ulanishga ruxsat bermang.")
            else:
                evidence.append(_ev("apk_embedded_urls", "APK ichidagi URL/domenlar", EvidenceStatus.ok, "URL yoki domen topilmadi.", source="apk-static-analysis"))
    except (zipfile.BadZipFile, ET.ParseError, KeyError, OSError, ValueError) as exc:
        evidence.append(_ev("apk_structure", "APK tuzilmasi", EvidenceStatus.warning, f"Statik APK o‘qish cheklangan: {type(exc).__name__}", 25, source="apk-static-analysis"))
        limitations.append("APK manifesti to‘liq ajratilmadi; natija statik belgilar bilan cheklangan.")
    return evidence, recommendations, limitations


def _axml_strings(data: bytes) -> list[str]:
    if len(data) < 28 or data[0:2] != b"\x03\x00":
        return []
    chunk_start = 8
    if len(data) < chunk_start + 28 or struct.unpack_from("<H", data, chunk_start)[0] != 0x0001:
        return []
    header_size = struct.unpack_from("<H", data, chunk_start + 2)[0]
    count = struct.unpack_from("<I", data, chunk_start + 8)[0]
    flags = struct.unpack_from("<I", data, chunk_start + 16)[0]
    strings_offset = struct.unpack_from("<I", data, chunk_start + 20)[0]
    utf8 = bool(flags & 0x100)
    offsets_start = chunk_start + header_size
    out = []
    for index in range(min(count, 10_000)):
        offset_pos = offsets_start + index * 4
        if offset_pos + 4 > len(data):
            break
        rel = struct.unpack_from("<I", data, offset_pos)[0]
        pos = chunk_start + strings_offset + rel
        if pos >= len(data):
            continue
        try:
            if utf8:
                length = data[pos + 1]
                out.append(data[pos + 2:pos + 2 + length].decode("utf-8", errors="replace"))
            else:
                length = struct.unpack_from("<H", data, pos)[0]
                out.append(data[pos + 2:pos + 2 + length * 2].decode("utf-16le", errors="replace"))
        except (IndexError, struct.error):
            continue
    return out


def _axml_manifest_metadata(data: bytes) -> dict[str, object]:
    """Read common Android Binary XML attributes without resolving resources."""
    strings = _axml_strings(data)
    if not strings or len(data) < 8:
        return {}
    string_chunk_size = struct.unpack_from("<I", data, 12)[0] if len(data) >= 16 else 0
    pos = 8 + string_chunk_size
    metadata: dict[str, object] = {"permissions": []}
    try:
        while pos + 8 <= len(data):
            chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
            if chunk_size < header_size or pos + chunk_size > len(data):
                break
            if chunk_type == 0x0102 and header_size >= 16 and pos + 36 <= len(data):
                attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + 24)
                name_index = struct.unpack_from("<I", data, pos + 20)[0]
                element = strings[name_index] if name_index < len(strings) else ""
                attrs_pos = pos + 16 + attr_start
                attrs = {}
                for index in range(min(attr_count, 256)):
                    attr_pos = attrs_pos + index * attr_size
                    if attr_size < 20 or attr_pos + 20 > pos + chunk_size:
                        break
                    attr_name_index, raw_index = struct.unpack_from("<II", data, attr_pos + 4)
                    attr_name = strings[attr_name_index] if attr_name_index < len(strings) else ""
                    value = strings[raw_index] if raw_index < len(strings) else ""
                    data_type = data[attr_pos + 15]
                    if not value and data_type == 3:
                        value_index = struct.unpack_from("<I", data, attr_pos + 16)[0]
                        value = strings[value_index] if value_index < len(strings) else ""
                    attrs[attr_name] = value
                if element == "manifest":
                    if attrs.get("package"):
                        metadata["package"] = attrs["package"]
                elif element == "application":
                    if attrs.get("label"):
                        metadata["application"] = attrs["label"]
                elif element in {"uses-permission", "uses-permission-sdk-23"} and attrs.get("name"):
                    metadata["permissions"].append(attrs["name"])
            pos += chunk_size
    except (IndexError, struct.error):
        return metadata
    return metadata


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int | None:
    for virtual_address, virtual_size, raw_ptr, raw_size in sections:
        span = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + span:
            offset = raw_ptr + (rva - virtual_address)
            return offset if offset < 20 * 1024 * 1024 else None
    return None


def _read_c_string(data: bytes, offset: int, limit: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\0", offset, min(len(data), offset + limit))
    return data[offset:end if end >= 0 else min(len(data), offset + limit)].decode("ascii", errors="replace")


def _pe_static_analysis(data: bytes) -> tuple[list[Evidence], list[str], list[str]]:
    evidence, recommendations, limitations = [], [], []
    if not data.startswith(b"MZ"):
        evidence.append(_ev("pe_signature", "PE signaturasi", EvidenceStatus.warning, "MZ DOS signaturasi topilmadi.", 30, source="pe-static-analysis"))
        return evidence, recommendations, ["PE header mavjud emas yoki fayl buzilgan."]
    if len(data) < 0x40:
        evidence.append(_ev("pe_signature", "PE signaturasi", EvidenceStatus.warning, "DOS header to‘liq emas.", 30, source="pe-static-analysis"))
        return evidence, recommendations, ["PE header to‘liq o‘qilmadi."]
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
        evidence.append(_ev("pe_signature", "PE signaturasi", EvidenceStatus.warning, "PE\\0\\0 signaturasi topilmadi.", 30, source="pe-static-analysis"))
        return evidence, recommendations, ["PE header mavjud emas yoki buzilgan."]
    machine, section_count, _, _, _, optional_size, characteristics = struct.unpack_from("<HHIIIHH", data, pe_offset + 4)
    optional = pe_offset + 24
    if optional + optional_size > len(data) or optional_size < 2:
        return [_ev("pe_signature", "PE signaturasi", EvidenceStatus.warning, "Optional header to‘liq emas.", 30, source="pe-static-analysis")], recommendations, ["PE optional header to‘liq o‘qilmadi."]
    magic = struct.unpack_from("<H", data, optional)[0]
    arch = {0x014C: "x86", 0x8664: "x64", 0x01C4: "ARM", 0xAA64: "ARM64"}.get(machine, f"unknown(0x{machine:04x})")
    evidence.append(_ev("pe_signature", "PE signaturasi", EvidenceStatus.ok, "PE\\0\\0 signaturasi aniqlandi.", source="pe-static-analysis"))
    evidence.append(_ev("pe_architecture", "PE arxitekturasi", EvidenceStatus.info, f"{arch}; optional_header=0x{magic:04x}", source="pe-static-analysis"))
    sections = []
    section_start = optional + optional_size
    for index in range(min(section_count, 96)):
        pos = section_start + index * 40
        if pos + 40 > len(data):
            limitations.append("PE section jadvali to‘liq o‘qilmadi.")
            break
        name = data[pos:pos + 8].rstrip(b"\0").decode("ascii", errors="replace")
        virtual_size, virtual_address, raw_size, raw_ptr, characteristics_value = struct.unpack_from("<IIII", data, pos + 8)[0:4] + (struct.unpack_from("<I", data, pos + 36)[0],)
        sections.append((virtual_address, virtual_size, raw_ptr, raw_size))
        evidence.append(_ev("pe_section", "PE section", EvidenceStatus.info, f"{name}: virtual={virtual_size}, raw={raw_size}, characteristics=0x{characteristics_value:08x}", source="pe-static-analysis"))
    directory_base = optional + (96 if magic == 0x10B else 112)
    import_rva = struct.unpack_from("<I", data, directory_base + 8)[0] if directory_base + 12 <= optional + optional_size else 0
    import_offset = _rva_to_offset(import_rva, sections) if import_rva else None
    imports = []
    if import_offset is not None:
        for index in range(256):
            pos = import_offset + index * 20
            if pos + 20 > len(data):
                break
            original_thunk, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, pos)
            if not any((original_thunk, name_rva, first_thunk)):
                break
            name_offset = _rva_to_offset(name_rva, sections)
            if name_offset is not None:
                imports.append(_read_c_string(data, name_offset))
    if imports:
        evidence.append(_ev("pe_imports", "PE importlari", EvidenceStatus.info, ", ".join(imports)[:900], source="pe-static-analysis"))
        raw_text = data.decode("latin-1", errors="ignore").lower()
        suspicious = [name for name in ("virtualalloc", "writeprocessmemory", "createremotethread", "winexec", "shellexecute", "urldownloadtofile", "createprocess", "loadlibrary", "getprocaddress") if name in raw_text]
        if suspicious:
            evidence.append(_ev("pe_suspicious_imports", "Shubhali PE importlari", EvidenceStatus.warning, ", ".join(suspicious), 30, source="pe-static-analysis"))
            recommendations.append("Shubhali importlarni ishlab chiqaruvchi va fayl manbasi bilan mustaqil tekshiring; faylni ishga tushirmang.")
    else:
        limitations.append("PE import jadvali ajratilmadi yoki mavjud emas.")
    security_rva = struct.unpack_from("<I", data, directory_base + 32)[0] if directory_base + 36 <= optional + optional_size else 0
    security_size = struct.unpack_from("<I", data, directory_base + 36)[0] if directory_base + 40 <= optional + optional_size else 0
    evidence.append(_ev("pe_digital_signature", "Raqamli imzo metadata", EvidenceStatus.info if security_rva and security_size else EvidenceStatus.unknown, "Authenticode security directory mavjud." if security_rva and security_size else "Raqamli imzo metadata topilmadi.", source="pe-static-analysis"))
    urls = _embedded_indicators(data)
    if urls:
        evidence.append(_ev("pe_embedded_urls", "PE ichidagi URL/domenlar", EvidenceStatus.warning, ", ".join(urls)[:900], 20, source="pe-static-analysis"))
        recommendations.append("Fayl ichidagi URL va domenlarni mustaqil tekshiring; noma’lum manbadan kelgan faylni ochmang.")
    suspicious_strings = [value for value in ("powershell", "cmd.exe", "rundll32", "mshta", "wscript", "download") if value in data.decode("latin-1", errors="ignore").lower()]
    if suspicious_strings:
        evidence.append(_ev("pe_suspicious_strings", "Shubhali PE satrlari", EvidenceStatus.warning, ", ".join(suspicious_strings), 20, source="pe-static-analysis"))
    return evidence, recommendations, limitations


def _extract_docx_text(data: bytes) -> str:
    # DOCX is an OpenXML ZIP. Read only document.xml; no macros or embedded files are executed.
    if (issues := _archive_safety_issues(data)):
        raise ValueError("DOCX archive safety guard: " + ", ".join(issues))
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        xml = archive.read("word/document.xml").decode("utf-8", errors="replace")
    xml = re.sub(r"</w:p>|<w:br[^>]*/>", "\n", xml)
    text = re.sub(r"<[^>]+>", " ", xml)
    text = text.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
    return re.sub(r"[ \t]+", " ", text).strip()[:MAX_DOCUMENT_TEXT]


def _extract_pdf_text(data: bytes) -> str:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data), strict=False)
    chunks = []
    total = 0
    for page in reader.pages:
        chunk = page.extract_text() or ""
        if chunk:
            chunks.append(chunk)
            total += len(chunk)
        if total >= MAX_DOCUMENT_TEXT:
            break
    return "\n".join(chunks)[:MAX_DOCUMENT_TEXT].strip()


def _document_text(ext: str, data: bytes):
    try:
        if ext == ".docx":
            return _extract_docx_text(data), "DOCX OpenXML"
        if ext == ".pdf":
            return _extract_pdf_text(data), "PDF text layer"
        if ext in {".txt", ".md", ".csv"}:
            return data.decode("utf-8", errors="replace")[:MAX_DOCUMENT_TEXT].strip(), "plain text"
    except Exception:
        return "", "extractor error"
    return "", "unsupported"


def _extract_file_metadata(ext: str, data: bytes) -> dict[str, str]:
    try:
        if ext == ".pdf":
            from pypdf import PdfReader

            metadata = PdfReader(io.BytesIO(data), strict=False).metadata or {}
            return {str(key).lstrip("/"): str(value) for key, value in metadata.items() if value is not None}
        if ext == ".docx":
            if _archive_safety_issues(data):
                return {}
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                xml = archive.read("docProps/core.xml").decode("utf-8", errors="replace")
            pairs = re.findall(
                r"<(?:dc:|cp:)(title|subject|creator|description|keywords|lastModifiedBy|created|modified)[^>]*>(.*?)</",
                xml,
                re.S,
            )
            return {key: re.sub(r"<[^>]+>", "", value).strip() for key, value in pairs if value.strip()}
    except Exception:
        return {}
    return {}


def scan_file_bytes(filename: str, data: bytes, content_type: str = ""):
    started = time.perf_counter()
    size = len(data)
    if size == 0:
        raise ValueError("Bo‘sh fayl.")
    if size > MAX_FILE:
        raise ValueError("Fayl 20 MB limitdan katta.")

    ext = Path(filename).suffix.lower()
    sha = hashlib.sha256(data).hexdigest()
    ev = [
        _ev("sha256", "SHA-256", EvidenceStatus.info, sha),
        _ev("size", "Fayl hajmi", EvidenceStatus.ok, f"{size} bayt"),
    ]
    dangerous = ext in DANGEROUS
    ev.append(_ev("extension", "Fayl turi", EvidenceStatus.warning if dangerous else EvidenceStatus.ok, f"Kengaytma: {ext or 'yo‘q'}", 18 if dangerous else 0))
    magic = next((name for sig, name in MAGICS if data.startswith(sig)), "Noma’lum")
    ev.append(_ev("magic", "Fayl signaturasi", EvidenceStatus.info, magic))
    if (mismatch := _mime_mismatch(filename, content_type, magic)):
        ev.append(_ev("mime_mismatch", "MIME mos kelmasligi", EvidenceStatus.warning, mismatch, 20))
    archive_ext = ext in {".docx", ".zip", ".apk"}
    archive_issues = _archive_safety_issues(data) if archive_ext and data.startswith(b"PK\x03\x04") else []
    if archive_ext and data.startswith(b"PK\x03\x04"):
        if archive_issues:
            ev.append(_ev("archive_safety", "Arxiv xavfsizlik tekshiruvi", EvidenceStatus.danger, "; ".join(archive_issues), 60, source="archive-safety"))
        else:
            ev.append(_ev("archive_safety", "Arxiv xavfsizlik tekshiruvi", EvidenceStatus.ok, "Arxiv yo‘llari va hajm chegaralari xavfsiz.", source="archive-safety"))
    analysis_recommendations = []
    analysis_limitations = []
    if ext == ".apk":
        apk_evidence, apk_recommendations, apk_limitations = _apk_static_analysis(data)
        ev.extend(apk_evidence)
        analysis_recommendations.extend(apk_recommendations)
        analysis_limitations.extend(apk_limitations)
    elif magic == "Windows executable" or ext in {".exe", ".dll"}:
        pe_evidence, pe_recommendations, pe_limitations = _pe_static_analysis(data)
        ev.extend(pe_evidence)
        analysis_recommendations.extend(pe_recommendations)
        analysis_limitations.extend(pe_limitations)
    double = any(filename.lower().endswith(x + y) for x in (".pdf", ".jpg", ".png", ".docx", ".txt") for y in DANGEROUS)
    ev.append(_ev("double_extension", "Ikki kengaytmali nom", EvidenceStatus.danger if double else EvidenceStatus.ok, "Yashirilgan bajariluvchi kengaytma ehtimoli." if double else "Ikki kengaytmali xavf signali yo‘q.", 35 if double else 0))
    metadata = _extract_file_metadata(ext, data)
    if metadata:
        detail = "; ".join(f"{key}={value}" for key, value in metadata.items())[:1000]
        ev.append(_ev("metadata", "Fayl metadata", EvidenceStatus.info, detail))

    document_ext = ext in {".docx", ".pdf", ".txt", ".md", ".csv"}
    image_ext = ext in {".png", ".jpg", ".jpeg", ".webp"}
    text, method = _document_text(ext, data) if document_ext else ("", "unsupported")
    if image_ext:
        try:
            text = vision_text(filename, data, content_type) or ""; method = "AI Vision OCR" if text else "provider unavailable"
        except Exception:
            text, method = "", "provider error"
    provider_limitations = []
    try:
        av=clamav_scan(data)
        if av.get('configured'):
            ev.append(_ev('clamav','Malware Detection',EvidenceStatus.danger if av.get('infected') else EvidenceStatus.ok,av.get('result',''),45 if av.get('infected') else 0,source='clamav'))
        else:
            ev.append(_ev('clamav','Malware Detection',EvidenceStatus.unknown,'ClamAV provider sozlanmagan.',source='clamav'))
            provider_limitations.append('ClamAV provideri mavjud emas; antivirus tekshiruvi bajarilmadi.')
    except Exception as exc:
        ev.append(_ev('clamav','Malware Detection',EvidenceStatus.unknown,f'ClamAV xatosi: {type(exc).__name__}',source='clamav'))
        provider_limitations.append('ClamAV provideri ishlamadi; antivirus tekshiruvi bajarilmadi.')
    try:
        yr=yara_scan(data)
        if yr.get('configured'):
            ev.append(_ev('yara','YARA Scan',EvidenceStatus.danger if yr.get('matched') else EvidenceStatus.ok,', '.join(yr.get('matches',[])) or 'YARA match topilmadi.',35 if yr.get('matched') else 0,source='yara'))
        else:
            ev.append(_ev('yara','YARA Scan',EvidenceStatus.unknown,'YARA qoidalari sozlanmagan.',source='yara'))
            provider_limitations.append('YARA provideri yoki qoidalari mavjud emas; YARA tekshiruvi bajarilmadi.')
    except Exception as exc:
        ev.append(_ev('yara','YARA Scan',EvidenceStatus.unknown,f'YARA xatosi: {type(exc).__name__}',source='yara'))
        provider_limitations.append('YARA provideri ishlamadi; YARA tekshiruvi bajarilmadi.')
    content_analyzed = bool(text.strip())
    if document_ext or image_ext:
        if content_analyzed:
            ev.append(_ev("document_text_extracted", "Hujjat matni", EvidenceStatus.ok, f"{method} orqali {len(text)} belgi lokal ajratildi va scam/phishing signallari tekshirildi.", source="document-text-extraction"))
            content = scan_message(text, "document")
            for item in content.evidence:
                ev.append(item.model_copy(update={"key": f"document_{item.key}", "source": "document-content-analysis"}))
        else:
            ev.append(_ev("document_text_unavailable", "Hujjat matni", EvidenceStatus.unknown, "Matn qatlami ajratilmadi. Skanerlangan PDF uchun OCR/Vision provider talab qilinadi.", source="document-text-extraction"))

    risk = assess_risk(ev)
    if content_analyzed:
        summary = "Fayl statik tekshirildi va hujjat matni lokal ajratilib Evidence Layer hamda Risk Engine orqali mazmuniy tahlil qilindi; faylning o‘zi bazaga saqlanmaydi."
        limitations = ["Antivirus sandbox yoki dinamik execution bajarilmadi.", "Hash reputatsiya xizmati hali ulanmagan."]
    else:
        summary = "Fayl statik metadata, signatura va SHA-256 asosida tekshirildi; faylning o‘zi bazaga saqlanmaydi."
        limitations = ["Antivirus sandbox yoki dinamik execution bajarilmadi.", "Hash reputatsiya xizmati hali ulanmagan."]
        if document_ext:
            limitations.append("Hujjat mazmuni ajratilmadi; skanerlangan PDF uchun OCR/Vision provider kerak bo‘lishi mumkin.")
    if not metadata:
        limitations.append("Fayl metadata ma’lumoti mavjud emas.")

    limitations.extend(provider_limitations)
    limitations.extend(analysis_limitations)
    if archive_issues:
        limitations.append("Arxiv mazmuni xavfsizlik chegarasi sababli ochilmadi.")

    result = ScanResponse(
        scan_id=str(uuid4()), scanner="file", target=filename, normalized_target=f"sha256:{sha}", risk=risk, summary_uz=summary, evidence=ev,
        recommendations=["Noma’lum manbadan kelgan bajariluvchi faylni ochmang.", "SHA-256 ni ishonchli threat-intelligence manbasi bilan solishtirish keyingi qatlamdir."],
        limitations=limitations, duration_ms=round((time.perf_counter() - started) * 1000, 2),
    )
    result.recommendations = analysis_recommendations + result.recommendations
    return result
