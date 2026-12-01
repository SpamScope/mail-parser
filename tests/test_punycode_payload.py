"""A text part declaring ``punycode`` is not re-encoded with it.

When a text payload holds surrogates, the generator encodes it again
with the declared charset.  The ``punycode`` encoder (RFC 3492, a
label encoding for IDNA, no charset for message text) costs the length
of the text times its distinct code points, and a sender chooses both.
``RecoveringMessage.set_payload()`` refuses it as it refuses any name
that is no codec, so ``as_string_safe()`` writes the octets as they
are.
"""

import base64
import time

import pytest

import mailparser
from mailparser.utils import RecoveringMessage

DISTINCT = 16000


def _forwarded(charset, body):
    return (
        "From: a@b.example\r\n"
        "Content-Type: multipart/mixed; boundary=O\r\n\r\n"
        "--O\r\nContent-Type: message/rfc822\r\n"
        "Content-Disposition: attachment; filename=a.eml\r\n\r\n"
        f"Content-Type: text/plain; charset={charset}\r\n"
        "Content-Transfer-Encoding: 8bit\r\n\r\n"
        f"{body}\r\n--O--\r\n"
    )


def _cjk(count):
    return "".join(chr(0x4E00 + i) for i in range(count))


@pytest.mark.parametrize("charset", ["punycode", "PUNYCODE", '"punycode"'])
def test_punycode_text_is_written_without_encoding(charset):
    text = _cjk(DISTINCT)
    started = time.perf_counter()
    mail = mailparser.parse_from_string(_forwarded(charset, text + "\udce9"))
    written = mail.message_as_string
    assert time.perf_counter() - started < 1
    wire = base64.b64decode(mail.attachments[0]["payload"])
    assert text.encode("utf-8") + b"\xe9" in wire
    assert text in written
    assert [a["filename"] for a in mail.attachments] == ["a.eml"]


def test_punycode_bytes_route_stays_linear():
    octets = bytes(0x80 + i % 128 for i in range(400000))
    raw = _forwarded("punycode", "").encode() + b""
    raw = raw.replace(b"\r\n--O--", octets + b"\r\n--O--")
    started = time.perf_counter()
    mail = mailparser.parse_from_bytes(raw)
    mail.message_as_string
    assert time.perf_counter() - started < 1
    assert octets in base64.b64decode(mail.attachments[0]["payload"])


def test_other_charsets_are_still_encoded():
    mail = mailparser.parse_from_string(_forwarded("utf-8", "café"))
    assert "caf\u00e9" in mail.attachments[0]["payload"]


@pytest.mark.parametrize(
    ("charset", "refused"),
    [
        ("punycode", True),
        ("PunyCode", True),
        ("utf-8", False),
    ],
)
def test_set_payload_refuses_only_punycode(charset, refused):
    message = RecoveringMessage()
    if refused:
        with pytest.raises(LookupError):
            message.set_payload("text", charset)
    else:
        message.set_payload("text", charset)
