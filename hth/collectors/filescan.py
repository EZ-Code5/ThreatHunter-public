"""File-system scanning: hashing, magic-byte sniffing and single-file analysis.

The module is standalone on purpose: other modules import it directly and it
must not depend on the rest of the package.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import stat
from pathlib import Path

DEFAULT_MAX_BYTES = 64 * 1024 * 1024

_HEAD_READ = 0x8006
_CHUNK_SIZE = 1024 * 1024

_KNOWN_EXT_HINTS = frozenset({".pdf", ".exe", ".dll", ".zip"})
_DISC_EXTS = frozenset({".iso", ".img"})

_OLE_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_LNK_SIGNATURE = b"\x4c\x00\x00\x00\x01\x14\x02\x00"
_ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06")


@dataclasses.dataclass(slots=True)
class FileAnalysis:
    """Result of analysing one file."""

    path: str
    size: int
    mtime: float
    sha256: str | None
    sha1: str | None
    md5: str | None
    filetype: str
    is_pe: bool = False
    error: str | None = None


def hash_file(path: str | Path, *, max_bytes: int | None = None) -> tuple[str, str, str]:
    """Return (sha256, sha1, md5) computed in ONE read pass. Raise OSError on failure."""
    limit = DEFAULT_MAX_BYTES if max_bytes is None else max_bytes
    file_path = Path(path)
    info = os.stat(file_path)
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"not a regular file: {file_path}")
    if info.st_size > limit:
        raise OSError(
            f"file too large ({_format_size(info.st_size)} > {_format_size(limit)} limit)"
        )
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK_SIZE), b""):
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
    return (sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest())


def sniff_type(head: bytes, *, path: str | None = None) -> str:
    """Classify from magic bytes; `path` is only used for extension hints."""
    if head[:2] == b"MZ":
        if _pe_header_valid(head):
            return "PE executable"
        return "DOS/PE (bad header)"
    if head[:4] == b"\x7fELF":
        return "ELF executable"
    if head[:4] in _ZIP_SIGNATURES:
        return _zip_refinement(head, path)
    if head[:8] == _OLE_SIGNATURE:
        return _ole_refinement(head, path)
    if head[:4] == b"%PDF":
        return "PDF document"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7-Zip archive"
    if head[:6] == b"Rar!\x1a\x07":
        return "RAR archive"
    if head[:2] == b"\x1f\x8b":
        return "gzip stream"
    if head[:3] == b"BZh":
        return "bzip2 archive"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz archive"
    if head[:8] == _LNK_SIGNATURE:
        return "Windows shortcut (LNK)"
    if head[:5] == b"{\\rtf":
        return "RTF document"
    if head[0x8001:0x8006] == b"CD001":
        return "ISO 9660 image"
    if _is_text(head):
        return _refine_text(head)
    extension = _extension_of(path)
    if extension in _DISC_EXTS:
        return "disc image"
    if extension in _KNOWN_EXT_HINTS:
        return f"unknown ({extension} extension)"
    return "unknown"


def analyze(path: str | Path, *, max_bytes: int | None = None) -> FileAnalysis:
    """Hash + classify one file. NEVER raise: on OSError return a FileAnalysis with
    error set, size/mtime 0, hashes None and filetype 'unknown'."""
    file_path = Path(path)
    try:
        info = os.stat(file_path)
    except OSError:
        return _error_analysis(path, "cannot access path")
    if not stat.S_ISREG(info.st_mode):
        return _error_analysis(path, "not a regular file")
    size = info.st_size
    mtime = info.st_mtime
    limit = DEFAULT_MAX_BYTES if max_bytes is None else max_bytes
    try:
        with open(file_path, "rb") as handle:
            head = handle.read(min(size, _HEAD_READ))
    except OSError:
        return _error_analysis(path, "cannot read file")
    filetype = sniff_type(head, path=str(path))
    is_pe = _pe_header_valid(head)
    if size > limit:
        return FileAnalysis(
            path=str(path),
            size=size,
            mtime=mtime,
            sha256=None,
            sha1=None,
            md5=None,
            filetype=filetype,
            is_pe=is_pe,
            error=_too_large_message(size, limit),
        )
    try:
        sha256, sha1, md5 = hash_file(file_path, max_bytes=limit)
    except OSError:
        return FileAnalysis(
            path=str(path),
            size=size,
            mtime=mtime,
            sha256=None,
            sha1=None,
            md5=None,
            filetype=filetype,
            is_pe=is_pe,
            error="hashing failed",
        )
    if size == 0:
        filetype = "empty file"
    return FileAnalysis(
        path=str(path),
        size=size,
        mtime=mtime,
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        filetype=filetype,
        is_pe=is_pe,
        error=None,
    )


def _pe_header_valid(head: bytes) -> bool:
    """Return True when an ``MZ`` header points at a ``PE\\0\\0`` signature."""
    if len(head) < 0x40 or not head.startswith(b"MZ"):
        return False
    e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
    if e_lfanew + 4 > len(head):
        return False
    return head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"


def _zip_refinement(head: bytes, path: str | None) -> str:
    """Refine a ZIP signature using the path extension as a hint."""
    extension = _extension_of(path)
    if extension in (".docx", ".xlsx", ".pptx"):
        return "Office Open XML"
    if extension == ".jar":
        return "Java archive"
    if extension == ".apk":
        return "Android package"
    if extension in (".odt", ".ods"):
        return "OpenDocument"
    return "ZIP archive"


def _ole_refinement(head: bytes, path: str | None) -> str:
    """Refine an OLE signature using the path extension as a hint."""
    extension = _extension_of(path)
    if extension == ".msi":
        return "MSI installer"
    if extension in (".doc", ".xls", ".ppt"):
        return "OLE document (legacy Office)"
    return "OLE compound file"


def _is_text(head: bytes) -> bool:
    """Return True when the head decodes as UTF-8 and only holds printable text."""
    if not head:
        return False
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(character.isprintable() or character in "\n\r\t" for character in text)


def _refine_text(head: bytes) -> str:
    """Apply the script/text refinement rules to a printable-text head."""
    text = head.decode("utf-8")
    first_line = text.split("\n", 1)[0]
    if first_line.startswith("#!"):
        return "script (shebang)"
    if "<#" in text or "$ErrorActionPreference" in text or "param(" in text:
        return "script (PowerShell)"
    if first_line.startswith("@echo off") or first_line.startswith("REM ") or first_line.startswith("::"):
        return "batch script"
    if first_line.startswith("<?xml"):
        return "XML document"
    if "<html" in text or "<!DOCTYPE html" in text:
        return "HTML document"
    if (first_line.startswith("{") or first_line.startswith("[")) and _parses_as_json(text):
        return "JSON document"
    return "text file"


def _parses_as_json(text: str) -> bool:
    """Return True when the text is a complete JSON document."""
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


def _extension_of(path: str | None) -> str:
    """Return the lower-cased extension of a path, or an empty string."""
    if not path:
        return ""
    return os.path.splitext(str(path))[1].lower()


def _error_analysis(path: str | Path, message: str) -> FileAnalysis:
    """Build the FileAnalysis returned when a path cannot be analysed."""
    return FileAnalysis(
        path=str(path),
        size=0,
        mtime=0.0,
        sha256=None,
        sha1=None,
        md5=None,
        filetype="unknown",
        is_pe=False,
        error=message,
    )


def _format_size(num: int) -> str:
    """Format a byte count in MB, matching the 'too large' message style."""
    return f"{num / (1024 * 1024):.0f} MB"


def _too_large_message(size: int, limit: int) -> str:
    """Build the 'too large' error message for a file above the limit."""
    return f"too large ({_format_size(size)} > {_format_size(limit)} limit)"
