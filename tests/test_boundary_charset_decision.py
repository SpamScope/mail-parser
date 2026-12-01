"""Both entry points choose one charset for an RFC 2231 boundary.

``_decoded_boundary()`` (str) reads a boundary whose charset names no
codec as Latin-1 text: the empty charset, a name outside RFC 2978
section 2.3 (the codec registry would fold ``utf-8@`` into ``utf-8``),
punycode and an unknown name.  The octet path of ``BytesMessage`` made
its own decision, so the parts behind the delimiter were hidden from
one entry point only (RFC 2046 section 5.1.1, RFC 2231 section 4).
"""

import pytest

import mailparser
from mailparser.utils import boundary_codec


def _message(declared, lines):
    out = (
        b"From: a@example.com\r\nContent-Type: multipart/mixed; "
        + declared
        + b"\r\n\r\n"
    )
    for index, line in enumerate(lines):
        out += (
            b"--"
            + line
            + b"\r\nContent-Type: application/octet-stream; "
            + b"name=p%d.bin\r\n\r\nX\r\n" % index
        )
    for line in lines:
        out += b"--" + line + b"--\r\n"
    return out


def _attachments(mail):
    return sorted(a["filename"] for a in mail.attachments)


CASES = [
    (b"boundary*=\"utf-8@''%C2%A0\"", [b"\xc2", "Â".encode(), b"\xc2\xa0"]),
    (b"boundary*=utf-8" + b"-" * 40 + b"''%C2%A0", [b"\xc2", b"\xc2\xa0"]),
    (b"boundary*=punycode''%C2%A0", [b"\xc2", b"\xc2\xa0"]),
    (b"boundary*=''a%A0", [b"a\xa0", b"a"]),
    (b"boundary*=''a%C2%A0", [b"a\xc2\xa0", b"a", b"a\xc2"]),
    (b"boundary*=x-unknown''a%C2%A0", [b"a\xc2\xa0", b"a", b"a\xc2"]),
    (b"boundary*=utf-8''a%C2%A0", [b"a\xc2\xa0", b"a"]),
    (b"boundary*=iso-8859-1''a%A0", [b"a\xa0", b"a"]),
]


@pytest.mark.parametrize("declared,lines", CASES)
def test_same_attachments_from_bytes_and_str(declared, lines):
    raw = _message(declared, lines)
    from_bytes = mailparser.parse_from_bytes(raw)
    from_str = mailparser.parse_from_string(raw.decode("latin-1"))
    assert _attachments(from_bytes) == _attachments(from_str)
    assert from_bytes.parser_error_defects == []
    assert from_str.parser_error_defects == []


def test_ill_formed_charset_reads_latin1_on_both():
    raw = _message(b"boundary*=\"utf-8@''%C2%A0\"", [b"\xc2", b"\xc2\xa0"])
    assert _attachments(mailparser.parse_from_bytes(raw)) == ["p0.bin"]
    text = mailparser.parse_from_string(raw.decode("latin-1"))
    assert _attachments(text) == ["p0.bin"]


def test_empty_charset_reads_latin1_on_both():
    raw = _message(b"boundary*=''a%A0", [b"a\xa0", b"a"])
    assert _attachments(mailparser.parse_from_bytes(raw)) == ["p1.bin"]
    text = mailparser.parse_from_string(raw.decode("latin-1"))
    assert _attachments(text) == ["p1.bin"]


@pytest.mark.parametrize(
    "charset,codec",
    [
        (None, "us-ascii"),
        ("", "latin-1"),
        ("utf-8@", "latin-1"),
        ("punycode", "latin-1"),
        ("x-unknown", "latin-1"),
        ("rot13", "rot13"),
        ("utf-8", "utf-8"),
        ("ISO-8859-1", "ISO-8859-1"),
    ],
)
def test_boundary_codec(charset, codec):
    assert boundary_codec(charset) == codec
