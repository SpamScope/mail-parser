"""A message of the caller that holds a lone surrogate must not raise.

``MailParser(message)`` accepts a message the caller parsed with the
email package, under a policy of the caller. A str given to the email
package can hold a surrogate that stands for no octet (``\\ud800``) or
a non-ASCII character next to an escaped octet (``é\\udcff``). The
policies refuse it, in two ways:

- ``compat32`` wraps the value in an ``unknown-8bit`` Header whose
  ``str()`` raises, and the email package calls ``str()`` on the fetched
  Content-Type, Content-Transfer-Encoding and parameters on its own;
- ``email.policy.default`` and ``email.policy.SMTP`` raise when the
  header is fetched.

The parser reads such a part through ``RecoveringMessage.reading()``
and fetches a refused header through ``RECOVERING_POLICY``, and it
never replaces or changes a part of the caller.
"""

import email
import email.message
import email.policy
import json
import pathlib

import pytest

import mailparser
from mailparser import utils
from mailparser.exceptions import MailParserError
from mailparser.utils import (
    RECOVERING_POLICY,
    RecoveringMessage,
    raw_payload,
)

FIXTURE = pathlib.Path(__file__).parent / "mails" / "mail_malformed_6"

POLICIES = {
    "compat32": email.policy.compat32,
    "default": email.policy.default,
    "SMTP": email.policy.SMTP,
}

SURROGATES = ["\ud800", "Café\udcff", "\udfff"]

HEADERS = {
    "Subject": "{}",
    "From (display name)": "{} <a@b.example>",
    "From (quoted display name)": '"{}" <a@b.example>',
    "From (local part)": "{}@b.example",
    "From (comment)": "a@b.example ({})",
    "Content-Type": "text/plain; charset={}",
    "Content-Transfer-Encoding": "{}",
    "Content-Disposition": 'attachment; filename="{}.txt"',
    "X-Custom": "{}",
    "Received": "from {} by x.example; Mon, 30 Nov 2026 19:00:00 +0100",
}

READS = [
    "mail_json",
    "mail_partial_json",
    "headers_json",
    "body",
    "attachments",
    "message_as_string",
    "mime_tree",
    "defects",
    "address_header_defects",
    "has_defects",
    "received",
    "received_raw",
    "x_custom_raw",
    "subject_raw",
    "get_server_ipaddress",
]


def _message(mail):
    message = mail.message
    assert message is not None
    return message


def _caller_message(text, policy):
    """Return the message a caller holds, as parsed under ``policy``.

    ``email.message_from_string()`` itself raises on a Content-Type
    with a lone surrogate under compat32, so the caller of such a
    message assembled it another way. Parse it with the recovering
    policy and give every part the policy of the caller instead.
    """
    try:
        return email.message_from_string(text, policy=policy)
    except UnicodeEncodeError:
        message = email.message_from_string(text, policy=RECOVERING_POLICY)
        for part in message.walk():
            part.policy = policy
        return message


def _header_text(header, surrogate):
    name = header.split(" (")[0]
    return f"{name}: {HEADERS[header].format(surrogate)}"


def _read(mail, name):
    value = getattr(mail, name)
    return (
        value("trusted.example") if name == "get_server_ipaddress" else value
    )


@pytest.fixture(name="fixture_text", scope="module")
def _fixture_text():
    return FIXTURE.read_bytes().decode("utf-8", "surrogateescape")


@pytest.mark.parametrize("policy", POLICIES)
def test_fixture_matches_the_message_the_parser_builds(policy, fixture_text):
    control = mailparser.parse_from_string(fixture_text)
    message = _caller_message(fixture_text, POLICIES[policy])
    mail = mailparser.MailParser(message)
    assert mail.from_ == [("", "sender@example.com")]
    assert mail.from_ == control.from_
    assert mail.has_defects is True
    assert mail.defects_categories == {
        "HeaderDecodeDefect",
        "MimeHeaderDefect",
    }
    assert [a["filename"] for a in mail.attachments] == ["café�.txt"]
    assert mail.mail_json == control.mail_json
    assert mail.mime_tree == control.mime_tree
    if policy == "compat32":
        # The other policies replace the escaped octet when they fetch it.
        assert mail.message_as_string == control.message_as_string


@pytest.mark.parametrize("surrogate", SURROGATES)
@pytest.mark.parametrize("header", sorted(HEADERS))
@pytest.mark.parametrize("policy", POLICIES)
def test_lone_surrogate_header_of_the_caller_is_evidence(
    policy, header, surrogate
):
    text = f"From: a@b.example\r\n{_header_text(header, surrogate)}\r\n"
    text += "\r\nbody\r\n"
    mail = mailparser.MailParser(_caller_message(text, POLICIES[policy]))
    for name in READS:
        try:
            value = _read(mail, name)
        except MailParserError:
            continue
        if name in ("mail_json", "mail_partial_json", "headers_json"):
            json.loads(value)
            value.encode("utf-8")
    assert mail.mail_json.encode("utf-8")
    assert mail.has_defects == mailparser.parse_from_string(text).has_defects


@pytest.mark.parametrize("policy", POLICIES)
def test_surrogates_in_nested_containers_and_sub_parts(policy):
    text = (
        "From: a@b.example\r\n"
        'Content-Type: multipart/mixed; boundary="outer"\r\n\r\n'
        "--outer\r\n"
        'Content-Type: multipart/mixed; boundary="inner"\r\n'
        'Content-Disposition: attachment; filename="\ud800.eml"\r\n\r\n'
        "--inner\r\n"
        "Content-Type: text/plain; charset=\udfff\r\n"
        "Content-Transfer-Encoding: Café\udcff\r\n\r\ninner\r\n"
        "--inner--\r\n"
        "--outer\r\nContent-Type: text/plain\r\n\r\nafter\r\n"
        "--outer--\r\n"
    )
    mail = mailparser.MailParser(_caller_message(text, POLICIES[policy]))
    assert "after" in mail.body
    assert mail.has_defects is True
    assert [entry["parent"] for entry in mail.mime_tree] == [None, 0, 1, 0]
    assert isinstance(mail.mail_json, str)
    assert isinstance(mail.message_as_string, str)


@pytest.mark.parametrize("policy", POLICIES)
def test_surrogate_header_values_are_kept_by_the_raw_accessors(policy):
    text = "X-Custom: Café\udcff\r\nReceived: from \ud800 by x\r\n\r\nx"
    mail = mailparser.MailParser(_caller_message(text, POLICIES[policy]))
    (custom,) = json.loads(str(mail.x_custom_raw))
    assert custom.startswith("Café")
    (received,) = mail.received_raw
    assert received.startswith("from ")
    assert received.endswith(" by x")
    received.encode("utf-8")


def test_header_index_is_unchanged_for_a_message_that_parses_today():
    text = (
        "From: a@b.example\r\nSubject: Caf\xc3\xa9 \xe2\x82\xac\r\n"
        "Received: from x by y; Mon, 30 Nov 2026 19:00:00 +0100\r\n"
        "X-Custom: one\r\nx-custom: two\r\n\r\nbody"
    )
    for policy in POLICIES.values():
        message = email.message_from_string(text, policy=policy)
        mail = mailparser.MailParser(message)
        expected = {}
        for name, value in message.items():
            expected.setdefault(name.lower(), []).append(value)
        assert mail._header_index == expected


@pytest.mark.parametrize("policy", POLICIES)
def test_caller_message_and_parts_are_not_changed(policy, fixture_text):
    message = _caller_message(fixture_text, POLICIES[policy])
    parts = list(message.walk())
    snapshot = [
        (part, dict(vars(part)), list(part.raw_items()), list(part.defects))
        for part in parts
    ]
    mail = mailparser.MailParser(message)
    for name in READS:
        try:
            _read(mail, name)
        except MailParserError:
            pass
    assert mail.message is message
    assert message.policy is POLICIES[policy]
    assert list(message.walk()) == parts
    for part, attributes, items, defects in snapshot:
        assert vars(part) == attributes
        assert list(part.raw_items()) == items
        assert list(part.defects) == defects
        assert not isinstance(part, RecoveringMessage)


def test_message_behaves_for_the_caller_as_before():
    message = email.message_from_string(
        "Subject: \ud800\r\nContent-Type: text/plain\r\n\r\nx",
    )
    mailparser.MailParser(message)
    # compat32 still refuses the value for the caller, as it always did.
    with pytest.raises(UnicodeEncodeError):
        str(message["Subject"])
    assert message.get_content_type() == "text/plain"
    assert message.get_payload() == "x"


def test_parsed_parts_are_read_directly():
    raw = (
        'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
        "--b\r\nContent-Type: text/plain\r\n\r\nx\r\n--b--\r\n"
    )
    for mail in (
        mailparser.parse_from_string(raw),
        mailparser.parse_from_bytes(raw.encode("utf-8")),
    ):
        parts = list(_message(mail).walk())
        assert all(isinstance(part, RecoveringMessage) for part in parts)
        assert all(RecoveringMessage.reading(part) is part for part in parts)
        assert [record.view for record in mail._tree_records] == parts
        assert all(record.view is record.part for record in mail._tree_records)


def test_reading_view_of_a_part_of_the_caller():
    message = email.message_from_string(
        "Content-Type: multipart/digest; boundary=b\r\n\r\n"
        "--b\r\n\r\nSubject: inner\r\n\r\nx\r\n--b--\r\n"
    )
    child = message.get_payload(0)
    assert isinstance(child, email.message.Message)
    view = RecoveringMessage.reading(child)
    assert view is not child
    assert view.policy is RECOVERING_POLICY
    assert view.get_content_type() == "message/rfc822"
    assert view.get_content_type() == child.get_content_type()
    assert vars(view)["_payload"] is vars(child)["_payload"]
    assert RecoveringMessage.reading(message).is_multipart()
    assert RecoveringMessage.reading(message).get_payload() is (
        message.get_payload()
    )


def test_reading_view_reads_what_the_caller_policy_refuses():
    message = email.message_from_string(
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Transfer-Encoding: Café\udcff\r\n\r\nx"
    )
    cte = message["Content-Transfer-Encoding"]
    with pytest.raises(UnicodeEncodeError):
        str(cte)
    with pytest.raises(UnicodeEncodeError):
        message.get_payload(decode=True)
    view = RecoveringMessage.reading(message)
    assert view.get_payload(decode=True) == b"x"
    assert raw_payload(message) == "x"


def test_raw_payload_of_a_multipart_part_of_the_caller_is_its_parts():
    message = email.message_from_string(
        "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
        "--b\r\nContent-Type: text/plain\r\n\r\nx\r\n--b--\r\n"
    )
    assert raw_payload(message) is message.get_payload()


@pytest.mark.parametrize("policy", ["default", "SMTP"])
def test_header_registry_error_falls_back_to_recovering_policy(policy):
    """``From: "`` makes the header registry raise ``IndexError``.

    The policy is the caller's code: whatever it raises, the value is
    fetched through ``RECOVERING_POLICY`` instead of escaping.
    """
    raw = b'From: "\r\nSubject: x\r\n\r\nbody\r\n'
    message = email.message_from_bytes(
        raw, policy=getattr(email.policy, policy)
    )
    mail = mailparser.MailParser(message)
    control = mailparser.parse_from_bytes(raw)
    assert mail.from_ == control.from_
    assert mail.subject == "x"
    assert mail.has_defects is control.has_defects
    # Python 3.15 fixed the registry: it then answers for itself.
    assert isinstance(utils.get_header(message, "from"), str)
