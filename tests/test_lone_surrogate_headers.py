"""Lone surrogates in str headers must not raise outside MailParserError.

A str given to ``parse_from_string()`` can hold a surrogate that stands
for no octet (``\\ud800``) or a non-ASCII character next to an escaped
octet (``é\\udcff``). compat32 wraps such a value in an
``unknown-8bit`` ``Header`` whose ``str()`` raises ``UnicodeEncodeError``,
and the email package calls ``str()`` on it in ``get_content_type()``
while parsing and in ``get_payload()`` and ``get_params()`` while reading.
"""

import email
import email.header
import email.policy

import pytest

import mailparser
from mailparser.utils import RECOVERING_POLICY, RecoveringPolicy

SURROGATES = ["\ud800", "Café\udcff", "\udfff"]

HEADERS = {
    "Content-Type": "text/plain; charset={}",
    "Content-Transfer-Encoding": "{}",
    "Content-Disposition": 'attachment; filename="{}.txt"',
    "Subject": "{}",
    "X-Custom": "{}",
}


def _message(mail):
    message = mail.message
    assert message is not None
    return message


@pytest.mark.parametrize("surrogate", SURROGATES)
@pytest.mark.parametrize("header", sorted(HEADERS))
def test_lone_surrogate_header_is_evidence(header, surrogate):
    value = HEADERS[header].format(surrogate)
    raw = f"From: a@b.example\r\n{header}: {value}\r\n\r\nbody\r\n"
    mail = mailparser.parse_from_string(raw)
    assert _message(mail).get_content_type() == "text/plain"
    assert mail.from_ == [("", "a@b.example")]
    if header == "Content-Disposition":
        assert mail.attachments[0]["payload"]
    else:
        assert mail.body.rstrip("\r\n") == "body"
    assert mail.has_defects
    # The wire value is kept as it was given.
    assert dict(_message(mail).raw_items())[header] == value
    mail.mail_json.encode("utf-8")
    mail.headers_json.encode("utf-8")
    assert isinstance(mail.message_as_string, str)


def test_lone_surrogate_in_a_sub_part_content_type():
    raw = (
        "From: a@b.example\r\n"
        'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
        "--b\r\nContent-Type: text/plain; charset=\ud800\r\n\r\nfirst\r\n"
        "--b\r\nContent-Type: text/plain\r\n\r\nsecond\r\n--b--\r\n"
    )
    mail = mailparser.parse_from_string(raw)
    assert [part.get_content_type() for part in _message(mail).walk()] == [
        "multipart/mixed",
        "text/plain",
        "text/plain",
    ]
    assert "first" in mail.body
    assert "second" in mail.body
    assert mail.has_defects
    mail.mail_json.encode("utf-8")
    assert isinstance(mail.message_as_string, str)


def test_recovering_policy_fetches_the_text_of_a_lone_surrogate():
    fetched = RECOVERING_POLICY.header_fetch_parse("Subject", "\ud800 x")
    assert isinstance(fetched, email.header.Header)
    assert str(fetched) == "\ud800 x"
    # The generator path still refuses it; as_string_safe() handles that.
    with pytest.raises(UnicodeEncodeError):
        fetched.encode()
    # Escaped octets and plain text are fetched as compat32 fetches them.
    escaped = RECOVERING_POLICY.header_fetch_parse("Subject", "\udcff")
    assert type(escaped) is email.header.Header
    assert str(escaped) == str(
        email.policy.compat32.header_fetch_parse("Subject", "\udcff")
    )
    assert RECOVERING_POLICY.header_fetch_parse("Subject", "Café") == "Café"
    assert isinstance(RECOVERING_POLICY.clone(linesep="\n"), RecoveringPolicy)


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_parsed_parts_share_the_recovering_policy(factory):
    raw = (
        "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
        "--b\r\nContent-Type: text/plain\r\n\r\nx\r\n--b--\r\n"
    )
    if factory == "string":
        mail = mailparser.parse_from_string(raw)
    else:
        mail = mailparser.parse_from_bytes(raw.encode("utf-8"))
    assert all(
        part.policy is RECOVERING_POLICY for part in _message(mail).walk()
    )
