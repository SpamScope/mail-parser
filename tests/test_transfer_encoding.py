"""Transfer decoding uses the MIME mechanism while preserving evidence."""

import base64
import email
import hashlib
import json

import pytest
from work_budget import bounded_text_work

import mailparser
from mailparser import utils

_HEADERS = (
    "Date: Thu, 01 Oct 2026 12:00:00 +0000\r\n"
    "From: sender@sender.example\r\n"
    "MIME-Version: 1.0\r\n"
)
_CTE = "Content-Transfer-Encoding"
_DATA = b"\x00\x80\xffCiao"
_ENCODED = base64.b64encode(_DATA).decode("ascii")


def _attachment(value):
    return (
        _HEADERS + "Content-Type: application/octet-stream\r\n"
        "Content-Disposition: attachment; filename=sample.bin\r\n"
        f"{_CTE}: {value}\r\n\r\n{_ENCODED}\r\n"
    )


@pytest.mark.parametrize("as_bytes", [True, False])
@pytest.mark.parametrize(
    "value",
    [
        "base64",
        "base64 (x)",
        "(x) BASE64",
        r"(outer (inner\) note))BaSe64(copy\(1)",
        "base64\r\n (one)\r\n\t(two)",
        "base64 \r\n \r\n\t(legacy)",  # RFC 5322 section 4.2
        "base64 (old\\\x01pair)",  # obs-qp
        "base64 (old\\\x00pair)",
        "base64 (café)",
    ],
)
def test_attachment_bytes_and_source(value, as_bytes, tmp_path):
    """The exported file, API and lazy size agree on the decoded octets."""
    source = _attachment(value)
    mail = (
        mailparser.parse_from_bytes(source.encode())
        if as_bytes
        else mailparser.parse_from_string(source)
    )
    (attachment,) = mail.attachments
    assert attachment["content_transfer_encoding"] == "base64"
    assert base64.b64decode(attachment["payload"]) == _DATA
    mail.write_attachments(tmp_path)
    assert (tmp_path / "sample.bin").read_bytes() == _DATA
    assert mail.mime_tree[0]["size"] == len(_DATA)
    assert mail.message is not None
    assert mail.message.get_payload(decode=True) == _DATA
    assert mail.message.get_payload() == _ENCODED + "\r\n"
    raw = dict(mail.message.raw_items())[_CTE]
    if as_bytes:
        raw = raw.encode("ascii", "surrogateescape").decode()
    assert raw == value
    assert not mail.has_defects
    assert mail.defects == []


@pytest.mark.parametrize(
    "value, payload",
    [
        ("(note) base64", "Y2Fmw6k="),
        ("Quoted-Printable (base64)", "caf=C3=A9"),
    ],
)
def test_inline_body_and_attachment_share_decoding(value, payload):
    """Decode before interpreting the charset in both inline views."""
    raw = (
        _HEADERS + "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Disposition: inline; filename=note.html\r\n"
        f"{_CTE}: {value}\r\n\r\n{payload}"
    )
    part = email.message_from_bytes(raw.encode())
    before = list(part.raw_items())
    for mail in (
        mailparser.parse_from_bytes(raw.encode()),
        mailparser.MailParser(part),
    ):
        assert mail.text_html == ["café"]
        assert mail.body == "café"
        assert base64.b64decode(mail.attachments[0]["payload"]) == (
            "café".encode()
        )
        assert mail.mime_tree[0]["size"] == 5
        assert not mail.has_defects
    assert list(part.raw_items()) == before
    assert part.get_payload() == payload
    assert part.defects == []


@pytest.mark.parametrize("value", ["7bit", "(a) 8bit (b)"])
def test_identity_encoding_keeps_unicode_body(value):
    """A comment on an identity mechanism cannot change string handling."""
    mail = mailparser.parse_from_string(
        _HEADERS + f"{_CTE}: {value}\r\n\r\nCafé"
    )
    assert mail.text_plain == ["Café"]
    assert mail.defects_categories == {"PayloadEncodingDefect"}


@pytest.mark.parametrize(
    "value, expected",
    [
        ("base64;", "Ciao"),
        ("base64:extra", "Ciao"),
        ("base64 (note), extra", "Ciao"),
        ("base64 trailing", "Ciao"),
        ("base64 (unfinished", "Ciao"),
        ("base64 (bad\x00comment)", "Ciao"),
        ("(base64)", "Q2lhbw=="),
        ("(unfinished base64", "Q2lhbw=="),
        ("base(note)64", "Q2lhbw=="),
        ("base64é", "Q2lhbw=="),
        ("", "Q2lhbw=="),
    ],
)
def test_recovery_reports_part_and_preserves_sibling(value, expected):
    """Never construct a mechanism from a comment or separate tokens."""
    raw = (
        _HEADERS + "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
        f"--b\r\n{_CTE}: {value}\r\n\r\nQ2lhbw==\r\n"
        f"--b\r\n{_CTE}: base64\r\n\r\nT0s=\r\n--b--\r\n"
    )
    mail = mailparser.parse_from_bytes(raw.encode())
    assert mail.text_plain == [expected, "OK"]
    assert mail.has_defects
    assert mail.defects_categories == {"MimeHeaderDefect"}
    (detail,) = mail.defects[0]["mime-headers"]
    assert detail.startswith(
        "MimeHeaderDefect: part 1, content-transfer-encoding[0]: "
        "invalid-transfer-encoding"
    )
    assert detail.endswith(f"raw={value!r}")
    assert mail.mime_tree[1]["defects"] == ["MimeHeaderDefect"]
    assert mail.mime_tree[2]["defects"] == []


def test_repeated_encoding_preserves_first_and_reports_occurrence():
    """A later declaration cannot silently change the selected encoding."""
    raw = (
        _HEADERS + f"{_CTE}: base64 (first)\r\n"
        f"{_CTE}: 8bit\r\n{_CTE}: 7bit;\r\n\r\nQ2lhbw=="
    )
    mail = mailparser.parse_from_string(raw)
    assert mail.body == "Ciao"
    assert mail.message is not None
    assert mail.message.get_all(_CTE) == ["base64 (first)", "8bit", "7bit;"]
    assert mail.defects[0]["mime-headers"] == [
        "MimeHeaderDefect: part 0, content-transfer-encoding[1]: "
        "duplicate-transfer-encoding; raw='8bit'",
        "MimeHeaderDefect: part 0, content-transfer-encoding[2]: "
        "duplicate-transfer-encoding, invalid-transfer-encoding: "
        "text after the mechanism; raw='7bit;'",
    ]


@pytest.mark.parametrize("encoding", ["7bit", "8bit", "binary", "base64"])
def test_multipart_checks_the_mechanism(encoding):
    """Only identity mechanisms are legal on a multipart container."""
    raw = (
        _HEADERS + "Content-Type: multipart/mixed; boundary=b\r\n"
        f"{_CTE}: {encoding} (container)\r\n\r\n"
        "--b\r\n\r\nOK\r\n--b--\r\n"
    )
    parsed = mailparser.parse_from_string(raw)
    assert parsed.message is not None
    assert bool(parsed.message.defects) == (encoding == "base64")
    caller = email.message_from_string(raw)
    before = list(caller.defects)
    for mail in (parsed, mailparser.MailParser(caller)):
        assert mail.body == "OK"
        assert mail.has_defects == (encoding == "base64")
        if mail.has_defects:
            assert mail.defects_categories == {
                "InvalidMultipartContentTransferEncodingDefect"
            }
    assert caller.defects == before


def test_size_measurement_discards_only_its_own_decode_defects():
    """Direct reads retain stdlib diagnostics while tree reads do not."""
    raw = _attachment("base64 (note)").replace(_ENCODED, "T0s")
    mail = mailparser.parse_from_string(raw)
    assert mail.message is not None
    assert mail.message.defects == []
    assert mail.mime_tree[0]["size"] == 2
    assert mail.message.defects == []
    assert mail.message.get_payload(decode=True) == b"OK"
    assert mail.message.defects


def test_comment_depth_is_iterative():
    """Walk even deeply nested comments in bounded work."""
    value = "(" * 2048 + "comment" + ")" * 2048 + " base64"
    with bounded_text_work(utils, ("_transfer_encoding",), len(value)):
        mail = mailparser.parse_from_string(_attachment(value))
        assert base64.b64decode(mail.attachments[0]["payload"]) == _DATA
        assert mail.mime_tree[0]["size"] == len(_DATA)
        assert not mail.has_defects


@pytest.mark.parametrize("escaped", [True, False])
def test_multipart_comment_nul(escaped):
    """RFC 5322 section 4.1 allows NUL only as an obsolete quoted pair."""
    comment = "(a\\\x00b)" if escaped else "(a\x00b)"
    raw = (
        _HEADERS + "Content-Type: multipart/mixed; boundary=b\r\n"
        f"{_CTE}: 7bit {comment}\r\n\r\n"
        "--b\r\n\r\nOK\r\n--b--\r\n"
    )
    mail = mailparser.parse_from_string(raw)
    assert mail.body == "OK"
    assert mail.has_defects is not escaped
    if not escaped:
        assert "MimeHeaderDefect" in mail.defects_categories


@pytest.mark.parametrize("value", ["base64", "base64 (note)", "base64;"])
def test_attached_container_hash_matches_written_file(value, tmp_path):
    """A flattened container is text even with a forbidden declaration."""
    raw = (
        _HEADERS + "Content-Type: multipart/mixed; boundary=b\r\n"
        "Content-Disposition: attachment; filename=sample.mim\r\n"
        f"{_CTE}: {value}\r\n\r\n"
        "--b\r\nContent-Type: text/plain\r\n\r\nOK\r\n--b--\r\n"
    )
    mail = mailparser.parse_from_string(raw)
    mail.write_attachments(tmp_path)
    data = (tmp_path / "sample.mim").read_bytes()
    assert data == raw.replace("\r\n", "\n").encode("ascii")
    (attachment,) = mail.attachments
    assert not attachment["binary"]
    assert attachment["content_transfer_encoding"] == value
    output = []
    utils.print_attachments(mail.attachments, True, emit=output.append)
    assert json.loads(output[0])["sha256"] == hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("value", ["base64", "base64 (note)", "base64;"])
def test_charset_never_applies_to_the_base64_alphabet(value, tmp_path):
    """An extraneous octet must not trigger charset conversion of Base64."""
    raw = (
        _HEADERS
        + "Content-Type: application/octet-stream; charset=utf-16le\r\n"
        "Content-Disposition: attachment; filename=sample.bin\r\n"
        f"{_CTE}: {value}\r\n\r\n"
    ).encode() + b"T0s=\xff"
    mail = mailparser.parse_from_bytes(raw)
    mail.write_attachments(tmp_path)
    assert (tmp_path / "sample.bin").read_bytes() == b"OK"
    assert mail.mime_tree[0]["size"] == 2
    assert mail.message is not None
    assert mail.message.get_payload(decode=True) == b"OK"


def test_mechanism_is_shared_until_the_header_changes(monkeypatch):
    """The original header and an edited header are each scanned once."""
    calls = []
    scan = utils._transfer_encoding

    def counted(value):
        calls.append(value)
        return scan(value)

    monkeypatch.setattr(utils, "_transfer_encoding", counted)
    raw = _HEADERS + f"{_CTE}: base64 (note)\r\n\r\nQ2lhbw=="
    mail = mailparser.parse_from_string(raw)
    assert mail.body == "Ciao"
    assert mail.mime_tree[0]["size"] == 4
    assert mail.mime_tree[0]["content_transfer_encoding"] == "base64 (note)"
    assert mail.message is not None
    assert mail.message.get_payload(decode=True) == b"Ciao"
    mail.message.replace_header(_CTE, "7bit (new)")
    assert mail.message.get_payload(decode=True) == b"Q2lhbw=="
    del mail.message[_CTE]
    assert mail.message.get_payload(decode=True) == b"Q2lhbw=="
    assert calls == ["base64 (note)", "7bit (new)"]

    calls.clear()
    caller = email.message_from_string(raw)
    caller["Content-ID"] = "<note@sender.example>"
    parsed = mailparser.MailParser(caller)
    assert parsed.text_plain == ["Ciao"]
    assert parsed.mime_tree[0]["content_id"] == "<note@sender.example>"
    assert calls == ["base64 (note)"]
