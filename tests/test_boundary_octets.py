"""The bytes and the str entry points split a multipart in the same places.

``BytesParser`` keeps the octets of a non-ASCII boundary as surrogate
escapes, in the header and in the body lines alike, but ``compat32``
fetches the header as an ``unknown-8bit`` Header whose ``str()`` shows
U+FFFD for each escape.  The delimiter never matched, and the parts
behind it stayed in the body of the root: an attachment visible to the
str entry point and to a mail client was invisible to the bytes one.
The boundary is read again as stored, so both split the message alike
(RFC 2046 section 5.1.1 says a boundary is ASCII; the parser recovers
what a reader tolerant of 8-bit text finds, and reports the violation).
"""

import json
import pathlib
import subprocess
import sys

import pytest

import mailparser

_FIXTURE = pathlib.Path(__file__).parent / "mails" / "mail_malformed_12"
_HEADERS = (
    "From: sender@example.com\r\nTo: victim@example.com\r\n"
    "Subject: test\r\nDate: Mon, 30 Nov 2026 19:00:00 +0100\r\n"
    "Message-ID: <t@example.com>\r\nMIME-Version: 1.0\r\n"
)
_BINARY = (
    'Content-Type: application/octet-stream; name="x.bin"\r\n'
    'Content-Disposition: attachment; filename="x.bin"\r\n\r\nHIDDEN\r\n'
)
_TEXT = "Content-Type: text/plain\r\n\r\nvisible\r\n"
_OUTSIDE = (
    "MimeHeaderDefect: part {part}, invalid-boundary-parameter: "
    "characters outside RFC 2046 bchars; raw={raw!r}"
)
_FACTORIES = pytest.mark.parametrize("factory", ["bytes", "string"])


def _parse(raw, factory):
    """Parse the text through the bytes or the str entry point."""
    if factory == "bytes":
        return mailparser.parse_from_bytes(raw.encode("utf-8"))
    return mailparser.parse_from_string(raw)


def _flat(boundary, declared=None):
    """A multipart with a text part and an attachment."""
    declared = declared or f'boundary="{boundary}"'
    return (
        f"{_HEADERS}Content-Type: multipart/mixed; {declared}\r\n\r\n"
        f"--{boundary}\r\n{_TEXT}--{boundary}\r\n{_BINARY}--{boundary}--\r\n"
    )


def _mime_defects(mail):
    return [
        detail
        for defect in mail.defects
        for detail in defect.get("mime-headers", [])
    ]


def _assert_split(mail):
    """The parts are found and the attachment octets are intact."""
    assert mail.body == "visible"
    assert [item["filename"] for item in mail.attachments] == ["x.bin"]
    assert len(mail.mime_tree) == 3


def _message(mail):
    """The parsed message; Pyright sees ``mail.message`` as Optional."""
    assert mail.message is not None
    return mail.message


def test_fixture_is_split_by_every_entry_point(tmp_path):
    """The bytes of the fixture give the same parts as its text."""
    raw = _FIXTURE.read_bytes()
    mails = (
        mailparser.parse_from_bytes(raw),
        mailparser.parse_from_file(str(_FIXTURE)),
        mailparser.parse_from_string(raw.decode("utf-8")),
    )
    for number, mail in enumerate(mails):
        _assert_split(mail)
        assert mail.defects_categories == {"MimeHeaderDefect"}
        assert _mime_defects(mail) == [_OUTSIDE.format(part=0, raw="Bé")]
        mail.write_attachments(str(tmp_path / str(number)))
        assert (tmp_path / str(number) / "x.bin").read_bytes() == b"HIDDEN"
        assert mail.mime_tree[0]["boundary"] == "Bé"
        mail.mail_json.encode("utf-8")
        mail.mime_tree_json.encode("utf-8")
        mail.message_as_string.encode("utf-8", "surrogateescape")


@_FACTORIES
@pytest.mark.parametrize(
    "boundary",
    [
        pytest.param("Bé", id="accented"),
        pytest.param("é", id="only non-ASCII"),
        pytest.param("日本語", id="CJK"),
        pytest.param("aébéc", id="two escapes apart"),
        pytest.param("é" * 80, id="long"),
    ],
)
def test_quoted_boundary(boundary, factory):
    """Every non-ASCII boundary splits the message."""
    mail = _parse(_flat(boundary), factory)

    _assert_split(mail)
    assert _mime_defects(mail)[0].startswith(
        "MimeHeaderDefect: part 0, invalid-boundary-parameter: characters"
    )


@_FACTORIES
def test_token_boundary(factory):
    """A boundary that is no quoted string splits as well."""
    mail = _parse(_flat("Bé", declared="boundary=Bé"), factory)

    _assert_split(mail)


@_FACTORIES
def test_trailing_whitespace_after_the_octets(factory):
    """The boundary is stripped as the email package strips it."""
    mail = _parse(_flat("Bé", declared='boundary="Bé  "'), factory)

    _assert_split(mail)


@_FACTORIES
def test_parameter_after_the_boundary(factory):
    """The neighbouring parameters keep their meaning."""
    mail = _parse(
        _flat("Bé", declared='boundary="Bé"; charset=utf-8; foo=bar'),
        factory,
    )

    _assert_split(mail)


def test_rfc2231_percent_encoded_boundary_is_read_as_text():
    """A decoded value is text: the str entry point splits on it.

    The bytes entry point keeps the body lines as escaped octets, which
    no decoded value matches; that is not a lost octet of the header
    and is left as it was.
    """
    mail = mailparser.parse_from_string(
        _flat("Bé", declared="boundary*=utf-8''B%C3%A9")
    )

    _assert_split(mail)


@_FACTORIES
def test_ascii_boundary_is_unchanged(factory):
    """Nothing is read again when no octet was lost."""
    mail = _parse(_flat("plain"), factory)

    _assert_split(mail)
    assert mail.has_defects is False


def test_boundary_with_a_replacement_character_is_unchanged():
    """A U+FFFD that the sender wrote is a character, not a lost octet."""
    mail = mailparser.parse_from_bytes(_flat("a�b").encode("utf-8"))

    _assert_split(mail)
    mail = mailparser.parse_from_string(_flat("a�b"))
    _assert_split(mail)


def test_stored_header_is_not_changed():
    """Reading the boundary leaves the header as the sender wrote it."""
    raw = _flat("Bé").encode("utf-8")
    mail = mailparser.parse_from_bytes(raw)
    before = list(_message(mail).raw_items())

    _assert_split(mail)
    mail.message_as_string  # noqa: B018
    mail.mime_tree  # noqa: B018

    assert list(_message(mail).raw_items()) == before


@_FACTORIES
def test_nested_container(factory):
    """An inner multipart with its own non-ASCII boundary is split."""
    raw = (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="Bé"\r\n\r\n'
        f"--Bé\r\n{_TEXT}--Bé\r\n"
        'Content-Type: multipart/mixed; boundary="Çé"\r\n\r\n'
        f"--Çé\r\n{_BINARY}--Çé--\r\n--Bé--\r\n"
    )
    mail = _parse(raw, factory)

    assert mail.body == "visible"
    assert [item["filename"] for item in mail.attachments] == ["x.bin"]
    assert mail.mime_tree[0]["boundary"] == "Bé"
    assert mail.mime_tree[2]["boundary"] == "Çé"
    assert sorted(_mime_defects(mail)) == sorted(
        [
            _OUTSIDE.format(part=0, raw="Bé"),
            _OUTSIDE.format(part=2, raw="Çé"),
        ]
    )


@_FACTORIES
def test_attached_container(factory):
    """An attached container keeps its sub-parts, as mail_malformed_11."""
    raw = (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="outer"\r\n\r\n'
        f"--outer\r\n{_TEXT}--outer\r\n"
        'Content-Type: multipart/mixed; boundary="Bé"\r\n'
        'Content-Disposition: attachment; filename="fwd.eml"\r\n\r\n'
        f"--Bé\r\n{_TEXT}--Bé--\r\n--outer--\r\n"
    )
    mail = _parse(raw, factory)

    assert len(mail.mime_tree) == 4
    assert mail.mime_tree[3]["parent"] == 2
    assert mail.mime_tree[2]["boundary"] == "Bé"
    assert _mime_defects(mail) == [_OUTSIDE.format(part=2, raw="Bé")]
    mail.mail_json.encode("utf-8")
    mail.message_as_string.encode("utf-8", "surrogateescape")


def test_entry_points_agree_on_the_split():
    """Same parts, same defects, same JSON for text and bytes."""
    raw = _flat("Bé")
    left = mailparser.parse_from_bytes(raw.encode("utf-8"))
    right = mailparser.parse_from_string(raw)

    assert left.mime_tree == right.mime_tree
    assert left.defects == right.defects
    assert left.attachments == right.attachments


def test_command_line_reads_the_file_as_bytes():
    """``mail-parser -f`` finds the attachment behind the boundary."""
    result = subprocess.run(
        [sys.executable, "-m", "mailparser", "-f", str(_FIXTURE), "-j"],
        capture_output=True,
        check=True,
    )
    data = json.loads(result.stdout)

    assert [item["filename"] for item in data["attachments"]] == ["x.bin"]
    assert data["body"] == "visible"


@pytest.mark.parametrize("boundary", [b"\xe9", b"B", b"B\xe9\xe9"])
def test_flattened_container_keeps_its_delimiters_below_a_refusing_part(
    boundary,
):
    """
    Regression: a part that refuses its charset sends the export to the
    bytes pass, which could not write the replacement character the text
    pass used for an octet of the boundary.  The hand-built fallback then
    wrote the sub-parts without delimiters, preamble or epilogue, and a
    second parse found one part and no ``evil.exe``.  Both passes now
    write the octets of the header, so the delimiters are the ones the
    header declares (RFC 2046 section 5.1.1).
    """
    raw = (
        b'From: a@b.c\r\nContent-Type: multipart/mixed; boundary="'
        + boundary
        + b'"\r\n\r\npreamble\r\n--'
        + boundary
        + b'\r\nContent-Type: text/plain; charset="undefined"\r\n'
        b"Content-Transfer-Encoding: 8bit\r\n\r\n\xff\xfe text\r\n--"
        + boundary
        + b"\r\nContent-Type: application/x-msdownload\r\n"
        b'Content-Disposition: attachment; filename="evil.exe"\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\nTVqQAA==\r\n--"
        + boundary
        + b"--\r\nepilogue\r\n"
    )
    mail = mailparser.parse_from_bytes(raw)

    wire = mail.message_as_string.encode("utf-8", "surrogateescape")
    reparsed = mailparser.parse_from_bytes(wire)

    assert [item["filename"] for item in mail.attachments] == ["evil.exe"]
    assert b"\n--" + boundary + b"\n" in wire
    assert b"\n--" + boundary + b"--\n" in wire
    assert b"preamble\n" in wire
    assert wire.endswith(b"epilogue\n")
    assert len(reparsed.mime_tree) == len(mail.mime_tree) == 3
    assert [item["filename"] for item in reparsed.attachments] == ["evil.exe"]
