"""Header values of the caller that are not str never break the parser.

``MailParser(message)`` accepts a message the caller built with the
email package, where a compat32 header may hold an
``email.header.Header``.  The evidence kept for a failed unit
(``_declared_headers()``) runs outside every guard and must not raise,
and the hand-written flattening must treat a break inside such a value
as RFC 5322 section 2.2.3 does: only a break followed by white space is
a continuation, so the value never starts a header, a blank line or a
delimiter of its own (section 5).  RFC 2046 section 5.1.1 defines the
delimiter lines.
"""

import email
import json
from email.header import Header
from email.message import Message

import pytest

import mailparser
from mailparser import core
from mailparser.core import _declared_headers
from mailparser.utils import stored_text


class Unreadable(str):
    """A stored value whose text cannot be encoded."""

    def __str__(self):
        raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates")


def _caller_message(content_type, disposition):
    root = Message()
    root["From"] = "a@b.example"
    root["Content-Type"] = "multipart/mixed; boundary=B"
    text = Message()
    text["Content-Type"] = content_type
    text.set_payload("hello\n")
    attachment = Message()
    attachment["Content-Type"] = "application/octet-stream"
    attachment["Content-Disposition"] = disposition
    attachment.set_payload("QUJD\n")
    root.set_payload([text, attachment])
    return root


@pytest.mark.parametrize(
    "make",
    [
        Header,
        lambda text: Header(text + "; x=\ud800"),
    ],
    ids=["header", "header-surrogate"],
)
def test_header_object_values_are_read(make):
    message = _caller_message(
        make("text/plain"), make("attachment; filename=x.bin")
    )
    mail = mailparser.MailParser(message)
    assert mail.parser_error_defects == []
    assert len(mail.mime_tree) == 3
    assert len(mail.attachments) == 1
    declared = _declared_headers(list(message.walk())[2])
    assert declared.startswith("application/octet-stream")
    assert "filename=x.bin" in declared


def test_header_object_value_filename_is_listed():
    message = _caller_message(
        Header("text/plain"), Header("attachment; filename=x.bin")
    )
    mail = mailparser.MailParser(message)
    assert [a["filename"] for a in mail.attachments] == ["x.bin"]
    assert [e["filename"] for e in mail.mime_tree] == [None, None, "x.bin"]


def test_declared_headers_never_raise_on_an_unreadable_value():
    part = Message()
    part["Content-Type"] = Unreadable()
    part["Content-Disposition"] = Unreadable()
    assert _declared_headers(part) == (
        "<unreadable Unreadable>\nContent-Disposition: <unreadable Unreadable>"
    )


def test_stored_text_never_raises():
    assert stored_text("a") == "a"
    assert stored_text(Header("a b")) == "a b"
    assert stored_text(Unreadable()) == "<unreadable Unreadable>"


def test_declared_headers_bound_each_line_on_its_own():
    part = Message()
    part["Content-Type"] = "text/plain; name=" + "n" * 2000
    part["Content-Disposition"] = "attachment; filename=evidence.bin"
    declared = _declared_headers(part)
    first, second = declared.split("\n")
    assert len(first) == 511
    assert second == "Content-Disposition: attachment; filename=evidence.bin"
    assert len(declared) <= 1024


def test_long_content_type_keeps_the_filename_of_a_failed_part(monkeypatch):
    raw = (
        "Content-Type: multipart/mixed; boundary=B\r\n\r\n"
        "--B\r\nContent-Type: application/x-boom; name="
        + "n"
        * 2000
        + "\r\nContent-Disposition: attachment; filename=evidence.bin\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\nQUJD\r\n--B--\r\n"
    )
    original = core.mime_filename

    def failing(part, *args, **kwargs):
        if "x-boom" in str(part.get("content-type", "")):
            raise KeyError("injected")
        return original(part, *args, **kwargs)

    monkeypatch.setattr(core, "mime_filename", failing)
    mail = mailparser.parse_from_string(raw)
    (entry,) = mail.parser_error_defects
    assert "filename=evidence.bin" in entry["raw"]


def _flattened_container(value):
    """A caller container the hand-written flattening has to write."""
    root = Message()
    root["Content-Type"] = "multipart/mixed; boundary=B"
    root["X-T"] = value
    root["X-S"] = "\ud800"
    text = Message()
    text["Content-Type"] = "text/plain"
    text.set_payload("hello\n")
    refusing = Message()
    refusing["Content-Type"] = "text/plain; charset=utf-16"
    refusing["Content-Transfer-Encoding"] = "8bit"
    refusing.set_payload("\udce9\udce9\udce9\n")
    attachment = Message()
    attachment["Content-Type"] = "application/octet-stream"
    attachment["Content-Disposition"] = "attachment; filename=x.bin"
    attachment.set_payload("QUJD\n")
    root.set_payload([text, refusing, attachment])
    return root


@pytest.mark.parametrize(
    "value",
    ["a\n--B", "a\nX-Evil: 1", "a\n\n--B--\n"],
    ids=["delimiter", "header", "blank-line"],
)
def test_header_object_break_is_no_header_or_delimiter(value):
    message = _flattened_container(Header(value))
    again = email.message_from_string(
        mailparser.MailParser(message).message_as_string
    )
    assert [p.get_content_type() for p in again.walk()] == [
        "multipart/mixed",
        "text/plain",
        "text/plain",
        "application/octet-stream",
    ]
    assert sorted(k.lower() for k in again.keys()) == [
        "content-type",
        "x-s",
        "x-t",
    ]
    assert list(again.walk())[3].get_filename() == "x.bin"
    assert "x-evil" not in [k.lower() for k in again.keys()]


def _failing_boom_part(monkeypatch):
    original = core.mime_filename

    def failing(part, *args, **kwargs):
        if "x-boom" in str(part.get("content-type", "")):
            raise KeyError("injected")
        return original(part, *args, **kwargs)

    monkeypatch.setattr(core, "mime_filename", failing)


def _boom_message(content_type_tail, disposition):
    return (
        b"Content-Type: multipart/mixed; boundary=B\r\n\r\n"
        b"--B\r\nContent-Type: application/x-boom; name="
        + content_type_tail
        + b"\r\nContent-Disposition: "
        + disposition
        + b"\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJD\r\n--B--\r\n"
    )


def test_cut_evidence_is_reported_as_truncated(monkeypatch):
    _failing_boom_part(monkeypatch)
    raw = _boom_message(
        b"n" * 2000, b"attachment; filename=" + b"f" * 2000 + b".exe"
    )
    mail = mailparser.parse_from_bytes(raw)
    (entry,) = mail.parser_error_defects
    assert entry["truncated"] is True
    assert len(entry["raw"]) <= 1024


@pytest.mark.parametrize("from_bytes", [True, False])
def test_escaped_content_type_keeps_the_filename(monkeypatch, from_bytes):
    _failing_boom_part(monkeypatch)
    raw = _boom_message(b"\xe9" * 600, b"attachment; filename=evil.exe")
    if from_bytes:
        mail = mailparser.parse_from_bytes(raw)
    else:
        raw = raw.replace(b"\xe9", "\ud800".encode("utf-8", "surrogatepass"))
        mail = mailparser.parse_from_string(
            raw.decode("utf-8", "surrogatepass")
        )
    (entry,) = mail.parser_error_defects
    assert "filename=evil.exe" in entry["raw"]
    assert entry["truncated"] is True
    assert not entry["raw"].split("\n")[0].endswith(("\\x", "\\xe", "\\ud8"))


def _caller(header, **others):
    message = Message()
    message["From"] = others.get("sender", "a@example.com")
    message["Subject"] = header
    for name, value in others.get("extra", {}).items():
        message[name] = value
    message.set_payload("body")
    return message


def _attached(inner):
    outer = Message()
    outer["From"] = "b@example.com"
    outer["Content-Type"] = "multipart/mixed; boundary=B"
    attachment = Message()
    attachment["Content-Type"] = "message/rfc822"
    attachment["Content-Disposition"] = "attachment; filename=m.eml"
    attachment.set_payload([inner])
    outer.set_payload([attachment])
    return outer


@pytest.mark.parametrize("charset", ["utf-8", "unknown-8bit"])
@pytest.mark.parametrize("attached", [False, True])
def test_caller_header_object_is_text(charset, attached):
    """RFC 5322 section 2.2: a Header is the text of the field body."""
    header = Header("é", charset=charset)
    inner = _caller(header)
    message = _attached(inner) if attached else inner
    before = [(k, type(v)) for k, v in message.raw_items()]
    mail = mailparser.MailParser(message)
    mail.parse()
    assert mail.parser_error_defects == []
    assert "parser_error_defects" not in mail.mail
    json.loads(mail.mail_json)
    json.loads(mail.headers_json)
    assert mail.message_as_string
    assert [(k, type(v)) for k, v in message.raw_items()] == before
    if attached:
        assert [a["filename"] for a in mail.attachments] == ["m.eml"]
        assert mail.attachments[0]["payload"]
    else:
        assert mail.subject == "é"
        assert mail.headers["Subject"] == "é"
        assert "Subject: " in mail.message_as_string


def test_caller_header_object_flattens_as_the_stdlib_does():
    message = _caller(Header("é", charset="utf-8"))
    mail = mailparser.MailParser(message)
    subject = [
        line
        for line in mail.message_as_string.splitlines()
        if line.startswith("Subject")
    ]
    stdlib = [
        line
        for line in message.as_string().splitlines()
        if line.startswith("Subject")
    ]
    assert subject == stdlib


@pytest.mark.parametrize("charset", ["utf-8", "unknown-8bit"])
def test_caller_header_objects_in_every_reader(charset):
    def header(text):
        return Header(text, charset=charset)

    message = _caller(
        header("hello"),
        extra={
            "Date": header("Mon, 01 Jan 2024 10:00:00 +0000"),
            "Received": header(
                "from mx.example (mx.example [203.0.113.5]) by"
                " mail.example; Mon, 01 Jan 2024 10:00:00 +0000"
            ),
            "Content-Type": header("text/plain; charset=utf-8"),
            "To": header("Zoë <z@example.com>"),
        },
    )
    mail = mailparser.MailParser(message)
    assert mail.parser_error_defects == []
    assert mail.to == [("Zoë", "z@example.com")]
    assert mail.date is not None
    assert mail.date.year == 2024
    assert len(mail.received) == 1
    assert mail.received_raw
    json.loads(mail.mail_json)
    assert mail.message_as_string


def test_caller_header_object_in_from_keeps_the_address():
    message = _caller("x", sender=Header("A <a@example.com>", charset="utf-8"))
    mail = mailparser.MailParser(message)
    assert mail.from_ == [("A", "a@example.com")]
    assert mail.parser_error_defects == []


def test_header_without_chunks_reads_as_placeholder():
    """A Header that refuses str() and keeps no chunks never raises."""

    class Refusing(Header):
        def __str__(self):
            raise UnicodeEncodeError("ascii", "\u00e9", 0, 1, "refused")

    header = Refusing("\u00e9", charset="unknown-8bit")
    delattr(header, "_chunks")
    assert stored_text(header) == "<unreadable Refusing>"
