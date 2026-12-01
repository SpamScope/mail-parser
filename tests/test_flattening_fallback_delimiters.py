"""The hand-written flattening keeps the structure of a multipart.

When both generator passes refuse a message, ``as_string_safe()`` writes
the containers by hand.  RFC 2046 section 5.1.1 gives a multipart its
delimiter lines: without them a reader of the text sees no sub-part,
and a scanner that parses an attached representation again misses what
``attachments`` lists.  Headers go through ``policy.fold()``: RFC 5322
section 2.2.3 makes a break followed by white space the only
continuation, so a caller-built value never starts a header, a blank
line or a delimiter of its own.
"""

import base64
import email
from email.message import Message

import pytest

import mailparser
from mailparser.utils import as_string_safe


def _types(message):
    return [part.get_content_type() for part in message.walk()]


def _forwarded(header_value):
    """A str message: the attached container needs the hand-written pass.

    The header holds a surrogate that is no octet, which refuses the
    bytes pass, and the first sub-part a charset that refuses the text
    pass.
    """
    inner = (
        f"X-S: {header_value}\r\n"
        "Content-Type: multipart/mixed; boundary=C\r\n\r\n"
        "--C\r\nContent-Type: text/plain; charset=utf-16\r\n"
        "Content-Transfer-Encoding: 8bit\r\n\r\n\udce9\udce9\udce9\r\n"
        "--C\r\nContent-Type: application/x-msdownload\r\n"
        "Content-Disposition: attachment; filename=evil.exe\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\nTVqQAAMAAAAEAAAA\r\n"
        "--C--\r\n"
    )
    return (
        "Content-Type: multipart/mixed; boundary=O\r\n\r\n"
        "--O\r\nContent-Type: message/rfc822\r\n"
        "Content-Disposition: attachment; filename=fwd.eml\r\n\r\n"
        f"{inner}--O--\r\n"
    )


@pytest.mark.parametrize("header_value", ["\ud800", "\udce9"])
def test_attached_container_keeps_its_sub_parts(header_value):
    mail = mailparser.parse_from_string(_forwarded(header_value))
    forwarded = next(a for a in mail.attachments if a["filename"] == "fwd.eml")
    payload = forwarded["payload"]
    if forwarded["binary"]:
        payload = base64.b64decode(payload).decode("utf-8", "surrogateescape")

    assert _types(email.message_from_string(payload)) == [
        "multipart/mixed",
        "text/plain",
        "application/x-msdownload",
    ]
    assert [a["filename"] for a in mail.attachments] == [
        "fwd.eml",
        "evil.exe",
    ]
    assert "--C\n" in payload
    assert "\n--C--\n" in payload
    assert _types(email.message_from_string(mail.message_as_string)) == [
        "multipart/mixed",
        "message/rfc822",
        "multipart/mixed",
        "text/plain",
        "application/x-msdownload",
    ]


def _caller_message(value):
    """A caller-built multipart: a refusing sub-part and a lone surrogate."""
    root = Message()
    root["Content-Type"] = "multipart/mixed; boundary=B"
    root["X-T"] = value
    root["X-S"] = "\ud800"
    first = Message()
    first["Content-Type"] = "text/plain"
    first.set_payload("hello\n")
    refusing = Message()
    refusing["Content-Type"] = "text/plain; charset=utf-16"
    refusing["Content-Transfer-Encoding"] = "8bit"
    refusing.set_payload("\udce9\udce9\udce9\n")
    last = Message()
    last["Content-Type"] = "application/octet-stream"
    last["Content-Disposition"] = "attachment; filename=x.bin"
    last.set_payload("QUJD\n")
    root.set_payload([first, refusing, last])
    return root


@pytest.mark.parametrize(
    "value", ["a\n--B", "a\nX-Evil: 1", "a\n\n--B--", "a\r\n--B"]
)
def test_caller_built_header_is_a_continuation(value):
    message = _caller_message(value)
    text = as_string_safe(message)

    again = email.message_from_string(text)
    assert again.keys() == ["Content-Type", "X-T", "X-S"]
    assert _types(again) == _types(message)
    assert "X-Evil" not in again
    for line in text.split("\n\n", 1)[0].split("\n")[1:]:
        assert line.split(":", 1)[0] in ("X-T", "X-S") or line[:1] == " "


def test_multipart_without_a_boundary_is_written_as_before():
    message = _caller_message("v")
    del message["Content-Type"]
    message["Content-Type"] = "multipart/mixed"

    text = as_string_safe(message)

    assert "--B" not in text
    assert "hello" in text
