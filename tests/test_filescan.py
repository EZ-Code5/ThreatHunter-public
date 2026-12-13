"""Tests for hth.collectors.filescan."""

from __future__ import annotations

import hashlib

import pytest
from hth.collectors.filescan import analyze, hash_file, sniff_type

_OLE_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_LNK_SIGNATURE = b"\x4c\x00\x00\x00\x01\x14\x02\x00"


def _synthetic_pe(valid: bool = True) -> bytes:
    """Build a minimal PE image: MZ, e_lfanew at 0x3C, then PE\\0\\0 at e_lfanew."""
    data = bytearray(0x44)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")
    if valid:
        data[0x40:0x44] = b"PE\x00\x00"
    else:
        data[0x40:0x44] = b"XX\x00\x00"
    return bytes(data)


def test_hash_file_abc(tmp_path):
    target = tmp_path / "abc.txt"
    target.write_bytes(b"abc")
    sha256, sha1, md5 = hash_file(target)
    assert sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha1 == hashlib.sha1(b"abc").hexdigest()
    assert md5 == hashlib.md5(b"abc").hexdigest()


def test_hash_file_empty(tmp_path):
    target = tmp_path / "empty.bin"
    target.write_bytes(b"")
    sha256, sha1, md5 = hash_file(target)
    assert sha256 == hashlib.sha256(b"").hexdigest()
    assert sha1 == hashlib.sha1(b"").hexdigest()
    assert md5 == hashlib.md5(b"").hexdigest()


def test_analyze_empty_file(tmp_path):
    target = tmp_path / "empty.bin"
    target.write_bytes(b"")
    result = analyze(target)
    assert result.filetype == "empty file"
    assert result.size == 0
    assert result.sha256 == hashlib.sha256(b"").hexdigest()
    assert result.sha1 == hashlib.sha1(b"").hexdigest()
    assert result.md5 == hashlib.md5(b"").hexdigest()
    assert result.error is None


def test_pe_executable(tmp_path):
    target = tmp_path / "app.exe"
    target.write_bytes(_synthetic_pe(True))
    result = analyze(target)
    assert result.filetype == "PE executable"
    assert result.is_pe is True
    assert result.error is None


def test_pe_bad_header(tmp_path):
    target = tmp_path / "bad.exe"
    target.write_bytes(_synthetic_pe(False))
    result = analyze(target)
    assert result.filetype == "DOS/PE (bad header)"
    assert result.is_pe is False


def test_zip(tmp_path):
    target = tmp_path / "archive.zip"
    target.write_bytes(b"PK\x03\x04" + b"\x00" * 32)
    result = analyze(target)
    assert result.filetype == "ZIP archive"


def test_pdf(tmp_path):
    target = tmp_path / "doc.pdf"
    target.write_bytes(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    result = analyze(target)
    assert result.filetype == "PDF document"


def test_elf(tmp_path):
    target = tmp_path / "lib.elf"
    target.write_bytes(b"\x7fELF" + b"\x00" * 16)
    result = analyze(target)
    assert result.filetype == "ELF executable"


def test_rar(tmp_path):
    target = tmp_path / "a.rar"
    target.write_bytes(b"Rar!\x1a\x07" + b"\x00" * 16)
    result = analyze(target)
    assert result.filetype == "RAR archive"


def test_gzip(tmp_path):
    target = tmp_path / "a.gz"
    target.write_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 16)
    result = analyze(target)
    assert result.filetype == "gzip stream"


def test_bzip2(tmp_path):
    target = tmp_path / "a.bz2"
    target.write_bytes(b"BZh" + b"\x00" * 16)
    result = analyze(target)
    assert result.filetype == "bzip2 archive"


def test_xz(tmp_path):
    target = tmp_path / "a.xz"
    target.write_bytes(b"\xfd7zXZ\x00" + b"\x00" * 16)
    result = analyze(target)
    assert result.filetype == "xz archive"


def test_rtf(tmp_path):
    target = tmp_path / "a.rtf"
    target.write_bytes(b"{\\rtf}1\n")
    result = analyze(target)
    assert result.filetype == "RTF document"


def test_7zip(tmp_path):
    target = tmp_path / "archive.7z"
    target.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 16)
    result = analyze(target)
    assert result.filetype == "7-Zip archive"


def test_ole_compound(tmp_path):
    target = tmp_path / "compound.bin"
    target.write_bytes(_OLE_SIGNATURE + b"\x00" * 16)
    result = analyze(target)
    assert result.filetype == "OLE compound file"


def test_ole_msi(tmp_path):
    target = tmp_path / "installer.msi"
    target.write_bytes(_OLE_SIGNATURE + b"\x00" * 16)
    result = analyze(target)
    assert result.filetype == "MSI installer"


def test_ole_legacy_office(tmp_path):
    target = tmp_path / "legacy.doc"
    target.write_bytes(_OLE_SIGNATURE + b"\x00" * 16)
    result = analyze(target)
    assert result.filetype == "OLE document (legacy Office)"


def test_lnk(tmp_path):
    target = tmp_path / "link.lnk"
    target.write_bytes(_LNK_SIGNATURE + b"\x00" * 8)
    result = analyze(target)
    assert result.filetype == "Windows shortcut (LNK)"


def test_powershell_script(tmp_path):
    target = tmp_path / "run.ps1"
    target.write_bytes(b"$ErrorActionPreference = 'Stop'\nWrite-Host hi\n")
    result = analyze(target)
    assert result.filetype == "script (PowerShell)"


def test_batch_script(tmp_path):
    target = tmp_path / "run.bat"
    target.write_bytes(b"@echo off\r\nrem hi\r\n")
    result = analyze(target)
    assert result.filetype == "batch script"


def test_json_document(tmp_path):
    target = tmp_path / "data.json"
    target.write_bytes(b'{"a": 1}\n')
    result = analyze(target)
    assert result.filetype == "JSON document"


def test_text_file(tmp_path):
    target = tmp_path / "notes.txt"
    target.write_bytes(b"just some text\n")
    result = analyze(target)
    assert result.filetype == "text file"


def test_shebang_script(tmp_path):
    target = tmp_path / "run.sh"
    target.write_bytes(b"#!/bin/sh\necho hi\n")
    result = analyze(target)
    assert result.filetype == "script (shebang)"


def test_xml_document(tmp_path):
    target = tmp_path / "doc.xml"
    target.write_bytes(b'<?xml version="1.0"?>\n<a/>\n')
    result = analyze(target)
    assert result.filetype == "XML document"


def test_html_document(tmp_path):
    target = tmp_path / "page.html"
    target.write_bytes(b"<html><body></body></html>\n")
    result = analyze(target)
    assert result.filetype == "HTML document"


def test_unknown_binary(tmp_path):
    target = tmp_path / "blob.bin"
    target.write_bytes(b"\x00\x01\x02\xff\xfe")
    result = analyze(target)
    assert result.filetype == "unknown"


def test_unknown_extension_hint(tmp_path):
    target = tmp_path / "notes.pdf"
    target.write_bytes(b"\x00\x01\x02\xff")
    result = analyze(target)
    assert result.filetype == "unknown (.pdf extension)"


def test_disc_image_extension(tmp_path):
    target = tmp_path / "image.iso"
    target.write_bytes(b"\x00\x01\x02\xff")
    result = analyze(target)
    assert result.filetype == "disc image"


def test_iso_9660_image(tmp_path):
    target = tmp_path / "image.iso"
    data = bytearray(0x8006)
    data[0x8001:0x8006] = b"CD001"
    target.write_bytes(bytes(data))
    result = analyze(target)
    assert result.filetype == "ISO 9660 image"


def test_sniff_type_text_refinements():
    assert sniff_type(b"#!/bin/sh\n") == "script (shebang)"
    assert sniff_type(b"$ErrorActionPreference = 'x'\n") == "script (PowerShell)"
    assert sniff_type(b"@echo off\r\n") == "batch script"
    assert sniff_type(b'<?xml version="1.0"?>\n') == "XML document"
    assert sniff_type(b"<html></html>\n") == "HTML document"
    assert sniff_type(b'{"a": 1}\n') == "JSON document"
    assert sniff_type(b"plain text\n") == "text file"


def test_sniff_type_zip_refinements():
    head = b"PK\x03\x04" + b"\x00" * 32
    assert sniff_type(head) == "ZIP archive"
    assert sniff_type(head, path="a.docx") == "Office Open XML"
    assert sniff_type(head, path="a.xlsx") == "Office Open XML"
    assert sniff_type(head, path="a.pptx") == "Office Open XML"
    assert sniff_type(head, path="a.jar") == "Java archive"
    assert sniff_type(head, path="a.apk") == "Android package"
    assert sniff_type(head, path="a.odt") == "OpenDocument"
    assert sniff_type(head, path="a.ods") == "OpenDocument"


def test_sniff_type_ole_refinements():
    head = _OLE_SIGNATURE + b"\x00" * 8
    assert sniff_type(head) == "OLE compound file"
    assert sniff_type(head, path="i.msi") == "MSI installer"
    assert sniff_type(head, path="l.doc") == "OLE document (legacy Office)"
    assert sniff_type(head, path="l.xls") == "OLE document (legacy Office)"
    assert sniff_type(head, path="l.ppt") == "OLE document (legacy Office)"


def test_file_larger_than_max_bytes(tmp_path):
    target = tmp_path / "big.bin"
    target.write_bytes(b"x" * 2048)
    result = analyze(target, max_bytes=1024)
    assert result.sha256 is None
    assert result.sha1 is None
    assert result.md5 is None
    assert result.error is not None
    assert "too large" in result.error
    assert "limit" in result.error


def test_directory_path(tmp_path):
    result = analyze(tmp_path)
    assert result.error == "not a regular file"
    assert result.filetype == "unknown"
    assert result.size == 0
    assert result.mtime == 0.0


def test_missing_path(tmp_path):
    missing = tmp_path / "nope.bin"
    result = analyze(missing)
    assert result.error is not None
    assert result.filetype == "unknown"
    assert result.size == 0
    assert result.mtime == 0.0


def test_hash_file_missing_raises(tmp_path):
    with pytest.raises(OSError):
        hash_file(tmp_path / "nope.bin")


def test_hash_file_too_large(tmp_path):
    target = tmp_path / "big.bin"
    target.write_bytes(b"x" * 2048)
    with pytest.raises(OSError):
        hash_file(target, max_bytes=1024)
