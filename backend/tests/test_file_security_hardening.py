import io
import zipfile

import pytest

from app.schemas.scan import EvidenceStatus
from app.services import file_scan
from app.services.file_scan import scan_file_bytes


def _zip(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, value in entries:
            archive.writestr(name, value)
    return buffer.getvalue()


def _evidence(result, key):
    return next(item for item in result.evidence if item.key == key)


def test_mime_spoof_is_structured_evidence():
    result = scan_file_bytes("invoice.pdf", b"not a pdf", "image/png")
    evidence = _evidence(result, "mime_mismatch")
    assert evidence.status == EvidenceStatus.warning
    assert evidence.weight > 0


@pytest.mark.parametrize("entry_name", ["../escape.txt", "folder\\..\\escape.txt", "/absolute.txt", "C:\\absolute.txt"])
def test_zip_path_traversal_and_absolute_paths_are_blocked(entry_name):
    result = scan_file_bytes("sample.zip", _zip([(entry_name, b"safe")]), "application/zip")
    evidence = _evidence(result, "archive_safety")
    assert evidence.status == EvidenceStatus.danger
    assert "unsafe_entry_path" in evidence.detail


def test_zip_symlink_is_blocked():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("link")
        info.external_attr = (0o120777 << 16) | 0xA000
        archive.writestr(info, b"target")
    result = scan_file_bytes("sample.zip", buffer.getvalue(), "application/zip")
    assert "unsafe_entry_path" in _evidence(result, "archive_safety").detail


def test_archive_entry_count_limit():
    data = _zip([(f"entry-{index}.txt", b"") for index in range(file_scan.MAX_ARCHIVE_ENTRIES + 1)])
    result = scan_file_bytes("sample.zip", data, "application/zip")
    assert "entry_count" in _evidence(result, "archive_safety").detail


def test_archive_entry_size_limit():
    data = _zip([("large.bin", b"0" * (file_scan.MAX_ARCHIVE_ENTRY_SIZE + 1))])
    result = scan_file_bytes("sample.zip", data, "application/zip")
    assert "entry_size" in _evidence(result, "archive_safety").detail


def test_archive_total_uncompressed_size_limit():
    data = _zip([(f"large-{index}.bin", b"0" * (9 * 1024 * 1024)) for index in range(6)])
    result = scan_file_bytes("sample.zip", data, "application/zip")
    assert "total_uncompressed_size" in _evidence(result, "archive_safety").detail


def test_archive_compression_ratio_limit():
    data = _zip([("bomb.bin", b"0" * 200_000)])
    result = scan_file_bytes("sample.zip", data, "application/zip")
    assert "compression_ratio" in _evidence(result, "archive_safety").detail


def test_docx_archive_guard_prevents_unsafe_document_read():
    data = _zip([("../word/document.xml", b"<w:document/>")])
    result = scan_file_bytes("sample.docx", data, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    assert _evidence(result, "archive_safety").status == EvidenceStatus.danger
    assert "document_text_extracted" not in {item.key for item in result.evidence}


def test_provider_unavailable_and_timeout_do_not_fail_scan(monkeypatch):
    monkeypatch.setattr(file_scan, "clamav_scan", lambda data: {"configured": False})
    monkeypatch.setattr(file_scan, "yara_scan", lambda data: {"configured": False})
    result = scan_file_bytes("note.txt", b"safe", "text/plain")
    assert result.risk is not None
    assert any("ClamAV provideri" in item for item in result.limitations)
    assert any("YARA provideri" in item for item in result.limitations)

    def timeout(_data):
        raise TimeoutError("provider timeout")

    monkeypatch.setattr(file_scan, "clamav_scan", timeout)
    monkeypatch.setattr(file_scan, "yara_scan", timeout)
    result = scan_file_bytes("note.txt", b"safe", "text/plain")
    assert result.risk is not None
    assert any("ClamAV provideri ishlamadi" in item for item in result.limitations)
    assert any("YARA provideri ishlamadi" in item for item in result.limitations)
