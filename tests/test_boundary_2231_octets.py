"""An RFC 2231 boundary splits the message alike for bytes and str.

``boundary*=utf-8''%C3%A9`` decodes to ``é``, but a message parsed from
bytes holds its body lines as ASCII with surrogate escapes
(``--\\udcc3\\udca9``), so the decoded delimiter matched no line and
every part behind it stayed hidden from the bytes entry point only.
``BytesMessage.get_boundary()`` returns the percent-decoded octets as
``octets.decode("ascii", "surrogateescape")``, the form of the body
lines (RFC 2231 section 4, RFC 2046 section 5.1.1).  The declared value
is still reported by ``mime_boundary()``.
"""

import time

import pytest

import mailparser
from mailparser.utils import BytesMessage, RecoveringMessage

_HEAD = b"From: a@example.com\r\n"
_TEXT = b"Content-Type: text/plain\r\n\r\nvisible\r\n"
_EXE = (
    b"Content-Type: application/octet-stream; name=evil.exe\r\n"
    b"Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n"
)

_UTF8 = (b"boundary*=utf-8''%C3%A9", b"\xc3\xa9")
_LATIN = (b"boundary*=iso-8859-1''%E9", b"\xe9")
_ASCII = (b'boundary="plain"', b"plain")
_MIXED = (b"boundary*=utf-8''a%C3%A9b%20c", b"a\xc3\xa9b c")
_INNER = (b"boundary*=utf-8''%C3%BC", b"\xc3\xbc")
_CASES = pytest.mark.parametrize("pair", [_UTF8, _LATIN, _ASCII, _MIXED])


def _multipart(subtype, pair, parts):
    """A multipart with the declared boundary and the wire octets."""
    declared, wire = pair
    body = b"".join(b"--" + wire + b"\r\n" + part for part in parts)
    return (
        (
            b"Content-Type: multipart/"
            + subtype
            + b"; "
            + declared
            + b"\r\n\r\n"
        )
        + body
        + b"--"
        + wire
        + b"--\r\n"
    )


def _flat(pair):
    return _HEAD + _multipart(b"mixed", pair, [_TEXT, _EXE])


def _nested(pair, inner):
    part = _multipart(b"alternative", inner, [_TEXT, _EXE])
    return _HEAD + _multipart(b"mixed", pair, [part])


def _attached(pair):
    inner = _multipart(b"mixed", pair, [_TEXT, _EXE])
    return (
        _HEAD
        + b"Content-Type: message/rfc822\r\n\r\nMIME-Version: 1.0\r\n"
        + inner
    )


def _defects(pair):
    """Only a boundary outside bchars is reported (RFC 2046 5.1.1)."""
    return [] if pair is _ASCII else ["MimeHeaderDefect"]


def _message(mail):
    """The parsed message; Pyright sees ``mail.message`` as Optional."""
    assert mail.message is not None
    return mail.message


def _summary(mail):
    return (
        [item["filename"] for item in mail.attachments],
        mail.body,
        len(mail.mime_tree),
        sorted(mail.defects_categories),
    )


@_CASES
def test_flat_multipart_is_split(pair):
    """The attachment behind the delimiter is not hidden."""
    mail = mailparser.parse_from_bytes(_flat(pair))
    assert _summary(mail) == (["evil.exe"], "visible", 3, _defects(pair))


@_CASES
def test_nested_multipart_with_its_own_boundary(pair):
    """An inner multipart with a second RFC 2231 boundary is split too."""
    mail = mailparser.parse_from_bytes(_nested(pair, _INNER))
    assert _summary(mail) == (["evil.exe"], "visible", 4, ["MimeHeaderDefect"])


@_CASES
def test_attached_message_with_rfc2231_boundary(pair):
    """The multipart of an attached message/rfc822 is split."""
    mail = mailparser.parse_from_bytes(_attached(pair))
    assert [part["content_type"] for part in mail.mime_tree] == [
        "message/rfc822",
        "multipart/mixed",
        "text/plain",
        "application/octet-stream",
    ]


@pytest.mark.parametrize(
    "build",
    [
        lambda: _flat(_UTF8),
        lambda: _nested(_UTF8, _INNER),
        lambda: _attached(_UTF8),
    ],
)
def test_entry_points_agree(build):
    """Bytes and str (the same UTF-8 text) give the same result."""
    raw = build()
    from_bytes = mailparser.parse_from_bytes(raw)
    from_str = mailparser.parse_from_string(raw.decode("utf-8"))
    assert _summary(from_bytes) == _summary(from_str)


def test_declared_boundary_is_still_reported():
    """mime_boundary keeps the declared value and its violation."""
    mail = mailparser.parse_from_bytes(_flat(_UTF8))
    assert mail.mime_tree[0]["boundary"] == "é"
    details = [
        detail
        for defect in mail.defects
        for detail in defect.get("mime-headers", [])
    ]
    assert any(
        "invalid-boundary-parameter: characters outside RFC 2046 bchars"
        in detail
        for detail in details
    )


def test_get_boundary_is_the_escaped_octets():
    """Latin-1: the wire holds E9, not the UTF-8 of the decoded text."""
    mail = mailparser.parse_from_bytes(_flat(_LATIN))
    assert isinstance(_message(mail), BytesMessage)
    assert _message(mail).get_boundary() == "\udce9"
    wire = mail.message_as_string.encode("utf-8", "surrogateescape")
    delimiters = {line for line in wire.split(b"\n") if line.startswith(b"--")}
    assert delimiters == {b"--\xe9", b"--\xe9--"}


def test_invalid_utf8_octet_is_the_delimiter():
    """%FF names no UTF-8 text, but its octet is what the lines hold."""
    mail = mailparser.parse_from_bytes(
        _flat((b"boundary*=utf-8''%FF", b"\xff"))
    )
    assert _summary(mail)[:3] == (["evil.exe"], "visible", 3)


def test_reads_do_not_rewrite_the_message():
    """No set_boundary(): header and flattened text are stable."""
    mail = mailparser.parse_from_bytes(_flat(_UTF8))
    message = _message(mail)
    before = message["Content-Type"]
    first = mail.message_as_string
    message.get_boundary()
    mail.mime_tree
    assert mail.message_as_string == first
    assert message["Content-Type"] == before


def test_attached_container_payload_is_the_wire_octets(tmp_path):
    """The container holds escapes: a binary attachment, wire octets."""
    raw = _HEAD + _multipart(
        b"mixed",
        _LATIN,
        [
            b"Content-Type: message/rfc822\r\n"
            b'Content-Disposition: attachment; filename="in.eml"\r\n\r\n'
            + _flat(_UTF8)[len(_HEAD) :]
            + b"\r\n"
        ],
    )
    mail = mailparser.parse_from_bytes(raw)
    attachment = mail.attachments[0]
    assert attachment["binary"] is True
    assert "PayloadEncodingDefect" in mail.defects_categories
    mail.write_attachments(str(tmp_path))
    written = (tmp_path / "in.eml").read_bytes()
    assert b"--\xc3\xa9\n" in written


def test_every_part_carries_the_marker():
    """Each part of a bytes message is a BytesMessage, a str one not."""
    raw = _nested(_UTF8, _LATIN)
    from_bytes = _message(mailparser.parse_from_bytes(raw))
    from_str = _message(mailparser.parse_from_string(raw.decode("latin-1")))
    assert all(isinstance(part, BytesMessage) for part in from_bytes.walk())
    assert all(type(part) is RecoveringMessage for part in from_str.walk())


def test_epilogue_recovery_uses_the_same_boundary():
    """An inner boundary equal to the outer one is recovered alike."""
    raw = _nested(_UTF8, _UTF8)
    from_bytes = mailparser.parse_from_bytes(raw)
    from_str = mailparser.parse_from_string(raw.decode("utf-8"))
    assert "StartBoundaryNotFoundDefect" in from_bytes.defects_categories
    assert _summary(from_bytes) == _summary(from_str)
    assert _summary(from_bytes)[0] == ["evil.exe"]


def _many(count):
    return _HEAD + _multipart(b"mixed", _UTF8, [_TEXT] * count)


def _elapsed(count):
    raw = _many(count)
    start = time.perf_counter()
    mail = mailparser.parse_from_bytes(raw)
    assert len(mail.mime_tree) == count + 1
    assert mail.message_as_string
    elapsed = time.perf_counter() - start
    assert "ParserErrorDefect" not in mail.defects_categories
    return elapsed


def test_many_parts_parse_in_linear_time():
    """10,000 parts take less than 3 times the time of 5,000."""
    _elapsed(500)
    small = min(_elapsed(5000) for _ in range(2))
    large = min(_elapsed(10000) for _ in range(2))
    assert large / small < 3


_EMPTY_BOUNDARIES = pytest.mark.parametrize(
    "declared", [b"boundary*=utf-8''", b"boundary*=utf-8''%20"]
)


def _empty_boundary_message(declared):
    return (
        _HEAD
        + b"Content-Type: multipart/mixed; "
        + declared
        + b"\r\n\r\n--\r\nContent-Type: text/plain\r\n\r\nx\r\n------\r\n"
    )


@_EMPTY_BOUNDARIES
def test_empty_rfc2231_boundary_is_not_replaced_on_read(declared):
    """The generator keeps the empty boundary; the header is as sent.

    The parent returns the declared empty boundary for the generator;
    the octet form must not return a plain empty string, which the
    generator replaces with a random boundary stored in the message
    (RFC 2046 section 5.1.1 asks for one; the report is
    ``invalid-boundary-parameter: empty``).
    """
    mail = mailparser.parse_from_bytes(_empty_boundary_message(declared))
    before = list(_message(mail).raw_items())

    assert mail.message_as_string == mail.message_as_string
    assert list(_message(mail).raw_items()) == before
    assert "===" not in dict(before)["Content-Type"]


@_EMPTY_BOUNDARIES
def test_attached_container_with_empty_rfc2231_boundary_is_stable(declared):
    """The payload of an attached container is the same on every parse."""
    raw = (
        _HEAD + b"Content-Type: multipart/mixed; boundary=O\r\n\r\n--O\r\n"
        b"Content-Type: message/rfc822\r\n"
        b"Content-Disposition: attachment; filename=m.eml\r\n\r\n"
        + b"Content-Type: multipart/mixed; "
        + declared
        + b"\r\n\r\n--\r\nContent-Type: text/plain\r\n\r\nx\r\n------\r\n"
        b"--O--\r\n"
    )
    payloads = [
        [a["payload"] for a in mailparser.parse_from_bytes(raw).attachments]
        for _ in range(2)
    ]

    assert payloads[0] == payloads[1]
    assert payloads[0] and "===" not in payloads[0][0]


def _white_space_boundary(declared, wire):
    """``alt.exe`` sits behind ``--a``, ``wire.exe`` behind ``--wire``."""
    return (
        _HEAD
        + b"Content-Type: multipart/mixed; "
        + declared
        + b"\r\n\r\n--"
        + wire
        + b"\r\nContent-Type: text/plain\r\n\r\nvisible\r\n"
        b"--a\r\nContent-Type: application/octet-stream; name=alt.exe\r\n"
        b"\r\nALT\r\n--"
        + wire
        + b"\r\nContent-Type: application/octet-stream; name=wire.exe\r\n"
        b"\r\nWIRE\r\n--" + wire + b"--\r\n"
    )


@pytest.mark.parametrize(
    "declared, wire",
    [
        (b"boundary*=utf-8''a%C2%A0", b"a\xc2\xa0"),
        (b"boundary*=utf-8''a%E2%80%83", b"a\xe2\x80\x83"),
        (b"boundary*=utf-8''a%E3%80%80", b"a\xe3\x80\x80"),
        (b"boundary*=iso-8859-1''a%85", b"a\x85"),
        (b"boundary*=utf-8''a%20%C2%A0%20", b"a \xc2\xa0 "),
    ],
)
def test_trailing_unicode_white_space_is_stripped_alike(declared, wire):
    """Bytes and str strip the same suffix, so both name ``--a``."""
    raw = _white_space_boundary(declared, wire)
    from_bytes = mailparser.parse_from_bytes(raw)
    charset = "utf-8" if b"utf-8" in declared else "latin-1"
    from_str = mailparser.parse_from_string(raw.decode(charset))
    names = [item["filename"] for item in from_bytes.attachments]

    assert names == ["alt.exe"]
    assert [item["filename"] for item in from_str.attachments] == names
