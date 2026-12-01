"""A str body with a lone surrogate must not raise on any Python.

Up to Python 3.10 ``Message.get_payload()`` encodes a str payload with
``surrogateescape`` and raises ``UnicodeEncodeError`` on a surrogate that
stands for no octet, or on a non-ASCII character next to one. Later
releases fall back to ``raw-unicode-escape``; ``RecoveringMessage`` reads
the body as they do, so every supported Python gives the same result.
"""

import pytest

import mailparser

BODIES = ["café\udcff", "x\ud800", "\udfff"]
IDENTITY = ["", "7bit", "8bit", "binary"]
ENCODED = ["quoted-printable", "base64"]


def _message(mail):
    message = mail.message
    assert message is not None
    return message


def _raw(cte, body):
    header = f"Content-Transfer-Encoding: {cte}\r\n" if cte else ""
    return f"Content-Type: text/plain; charset=utf-8\r\n{header}\r\n{body}\r\n"


@pytest.mark.parametrize("body", BODIES)
@pytest.mark.parametrize("cte", IDENTITY + ENCODED)
def test_str_body_with_a_lone_surrogate_parses(cte, body):
    mail = mailparser.parse_from_string(_raw(cte, body))
    assert isinstance(mail.body, str)
    mail.mail_json.encode("utf-8")
    message = _message(mail)
    decoded = message.get_payload(decode=True)
    assert isinstance(decoded, bytes)
    assert isinstance(message.get_payload(), str)
    if cte in IDENTITY:
        # What Python 3.11 and later return for such a payload.
        assert decoded == (body + "\r\n").encode("raw-unicode-escape")


@pytest.mark.parametrize("body", BODIES)
def test_str_body_with_a_lone_surrogate_in_a_sub_part(body):
    raw = (
        'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
        "--b\r\nContent-Type: text/plain; charset=utf-8\r\n"
        f"Content-Transfer-Encoding: 8bit\r\n\r\n{body}\r\n"
        "--b\r\nContent-Type: text/plain\r\n\r\nsecond\r\n--b--\r\n"
    )
    mail = mailparser.parse_from_string(raw)
    assert "second" in mail.body
    mail.mail_json.encode("utf-8")
    first = _message(mail).get_payload(0)
    # The CRLF before a boundary belongs to the delimiter, not the body.
    assert first.get_payload(decode=True) == body.encode("raw-unicode-escape")


def test_base64_attachment_with_a_lone_surrogate_decodes_alike(tmp_path):
    """The written bytes must not depend on the Python version.

    Up to 3.10 the undecoded text used to come back as the charset view
    of the escaped octets, whose ``\\udXXX`` text is base64 alphabet and
    changed the extracted bytes; later releases return the text as it is.
    """
    raw = (
        'Content-Type: application/octet-stream; name="a.bin"\r\n'
        'Content-Disposition: attachment; filename="a.bin"\r\n'
        "Content-Transfer-Encoding: base64\r\n\r\nQUJD\udabc\r\n"
    )
    mail = mailparser.parse_from_string(raw)
    message = _message(mail)
    assert message.get_payload() == "QUJD\udabc\r\n"
    assert isinstance(message.get_payload(decode=True), bytes)
    mail.write_attachments(str(tmp_path))
    assert (tmp_path / "a.bin").read_bytes() == b"ABC"
