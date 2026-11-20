import io
import struct
import zipfile

from app.services.file_scan import scan_file_bytes


def _apk(manifest: bytes, extra: bytes = b"") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("META-INF/CERT.RSA", b"certificate metadata")
        archive.writestr("classes.dex", extra)
    return buffer.getvalue()


def _minimal_pe() -> bytes:
    data = bytearray(0x600)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x2022)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20B)
    # PE32+ import directory: data-directory table starts at optional+112; index 1.
    struct.pack_into("<II", data, optional + 120, 0x1000, 0x40)
    section = optional + 0xF0
    data[section:section + 8] = b".idata\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0xC0000040)
    struct.pack_into("<IIIII", data, 0x200, 0x1040, 0, 0, 0x1050, 0x1040)
    struct.pack_into("<Q", data, 0x240, 0x1060)
    data[0x250:0x250 + 14] = b"KERNEL32.dll\0"
    data[0x260:0x260 + 16] = b"\0\0CreateProcessA\0"
    data[0x280:0x280 + 25] = b"https://example.com/payload\0"
    return bytes(data)


def test_apk_manifest_permissions_certificate_and_embedded_url():
    manifest = b'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo"><uses-permission android:name="android.permission.SEND_SMS"/><application android:label="Demo"/></manifest>'''
    result = scan_file_bytes("demo.apk", _apk(manifest, b"https://example.com/api"), "application/vnd.android.package-archive")
    keys = {item.key for item in result.evidence}
    assert {"apk_manifest", "apk_package", "apk_permissions", "apk_signing_metadata", "apk_embedded_urls"} <= keys
    assert "apk_suspicious_permissions" in keys
    assert result.risk.score > 0


def test_malformed_apk_is_reported_without_execution():
    result = scan_file_bytes("broken.apk", b"not an apk", "application/vnd.android.package-archive")
    assert any(item.key == "apk_structure" for item in result.evidence)
    assert result.limitations


def test_pe_architecture_imports_and_embedded_url_are_static_only():
    result = scan_file_bytes("sample.exe", _minimal_pe(), "application/octet-stream")
    keys = {item.key for item in result.evidence}
    assert {"pe_signature", "pe_architecture", "pe_imports", "pe_suspicious_imports", "pe_embedded_urls"} <= keys
    assert "x64" in next(item.detail for item in result.evidence if item.key == "pe_architecture")
    assert result.risk.score > 0


def test_invalid_pe_header_is_reported_without_execution():
    result = scan_file_bytes("broken.dll", b"MZ" + b"\0" * 20, "application/octet-stream")
    assert any(item.key == "pe_signature" and item.status.value == "warning" for item in result.evidence)
    assert result.limitations
