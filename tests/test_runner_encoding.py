"""Tests for :func:`hth.core.winapi.runner.decode_output` encoding handling."""

from hth.core.winapi.runner import decode_output

# UTF-16LE byte-order mark, as emitted by PowerShell and other Windows tools.
BOM_UTF16_LE = b"\xff\xfe"


def test_plain_utf8_bytes():
    raw = "Hello, wörld — scan complete".encode()
    assert decode_output(raw) == "Hello, wörld — scan complete"


def test_utf8_with_bom():
    raw = b"\xef\xbb\xbf" + "UTF-8 BOM text ✓".encode()
    assert decode_output(raw) == "UTF-8 BOM text ✓"


def test_utf16_le_text_with_bom():
    text = "Schtasks: áéíóú ✓ naïve"
    raw = BOM_UTF16_LE + text.encode("utf-16-le")
    # The BOM must be stripped so the result is exactly the original text.
    assert decode_output(raw) == text


def test_empty_bytes():
    assert decode_output(b"") == ""


def test_invalid_bytes_do_not_raise():
    assert isinstance(decode_output(b"\xff\xfe\x00"), str)