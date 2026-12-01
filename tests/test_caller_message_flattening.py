"""A message of the caller is flattened through a copy, never itself.

``MailParser(message)`` accepts a message the caller parsed with the
email package.  The generator of the email package reads parameters of
the parts it writes and stores the boundary it invents with
``set_boundary()``: run on a plain message of the caller it raised
``TypeError`` for an RFC 2231 charset (RFC 2231 section 4) and rewrote
an empty boundary (RFC 2046 section 5.1.1).  ``as_string_safe()`` now
flattens a ``RecoveringMessage`` copy of the subtree under
``RECOVERING_POLICY``.
"""

import email
import email.message
import email.policy
import sys

import pytest

import mailparser
from mailparser.serialization import SerializationBudget, bounded_flatten
from mailparser.utils import (
    RECOVERING_POLICY,
    RecoveringMessage,
    as_string_safe,
    raw_payload,
)

HEADERS = (
    b"From: sender@example.com\r\nTo: victim@example.com\r\n"
    b"Subject: test\r\nDate: Mon, 30 Nov 2026 19:00:00 +0100\r\n"
    b"Message-ID: <t@example.com>\r\nMIME-Version: 1.0\r\n"
)
CHARSET_PART = (
    b"Content-Type: text/plain; charset*=utf-8''utf-8\r\n"
    b"Content-Transfer-Encoding: 8bit\r\n\r\ncaf\xc3\xa9\r\n"
)
EMPTY_BOUNDARY = (
    b'Content-Type: multipart/mixed; boundary=""\r\n\r\n'
    b"--\r\nContent-Type: text/plain\r\n\r\nx\r\n----\r\n"
)
ATTACHED = (
    b"Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n"
    b"Content-Type: multipart/mixed; boundary=i\r\n"
    b'Content-Disposition: attachment; filename="f.eml"\r\n\r\n'
    b"--i\r\n" + CHARSET_PART + b"--i--\r\n--o--\r\n"
)
RAW = {
    "charset": HEADERS + CHARSET_PART,
    "nested-charset": (
        HEADERS
        + b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
        + CHARSET_PART
        + b"--b--\r\n"
    ),
    "empty-boundary": HEADERS + EMPTY_BOUNDARY,
    "attached-charset": HEADERS + ATTACHED,
    "attached-empty-boundary": (
        HEADERS
        + b"Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n"
        + b"Content-Disposition: attachment; filename=f.eml\r\n"
        + EMPTY_BOUNDARY
        + b"--o--\r\n"
    ),
    "rfc822": (
        HEADERS
        + b"Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n"
        + b"Content-Type: message/rfc822\r\nContent-Disposition: "
        b'attachment; filename="m.eml"\r\n\r\n'
        + b"Subject: inner\r\n"
        + CHARSET_PART
        + b"--o--\r\n"
    ),
}
POLICIES = {
    "compat32": email.policy.compat32,
    "default": email.policy.default,
}


def _caller(name, policy):
    return email.message_from_bytes(RAW[name], policy=policy)


def _payload(part):
    """The payload as the part stores it, whatever the stub says."""
    return getattr(part, "_payload")


def _wire(message):
    """Headers and payload of every part, without any generator."""
    return [
        (
            list(part.raw_items()),
            _payload(part) if isinstance(_payload(part), str) else None,
            part.preamble,
            part.epilogue,
        )
        for part in message.walk()
    ]


@pytest.mark.parametrize("policy", POLICIES.values(), ids=POLICIES)
@pytest.mark.parametrize("name", RAW)
def test_caller_message_reads_without_error_or_change(name, policy):
    message = _caller(name, policy)
    before = _wire(message)
    mail = mailparser.MailParser(message)
    mail.parse()

    assert mail.message is message
    assert isinstance(mail.message_as_string, str)
    assert mail.attachments is not None
    assert mail.mail_json.encode("utf-8")
    assert _wire(message) == before
    assert type(message) is not RecoveringMessage


def test_rfc2231_charset_text_part_is_flattened():
    mail = mailparser.MailParser(_caller("charset", email.policy.compat32))
    mail.parse()

    text = mail.message_as_string

    assert text.endswith("Content-Transfer-Encoding: base64\n\nY2Fmw6kNCg==\n")


def test_attached_container_with_rfc2231_charset_is_read():
    mail = mailparser.MailParser(
        _caller("attached-charset", email.policy.compat32)
    )
    mail.parse()

    assert len(mail.attachments) == 1
    assert "Y2Fmw6k=" in mail.attachments[0]["payload"]
    assert mail.mail_json.encode("utf-8")


@pytest.mark.parametrize("policy", POLICIES.values(), ids=POLICIES)
def test_empty_boundary_is_kept_and_reported(policy):
    message = _caller("empty-boundary", policy)
    content_type = message["content-type"]
    mail = mailparser.MailParser(message)
    mail.parse()

    text = mail.message_as_string

    assert message["content-type"] == content_type
    assert "===============" not in text
    assert 'boundary=""\n\n--\nContent-Type: text/plain\n\nx\n----\n' in text
    assert "invalid-boundary-parameter: empty" in str(mail.defects)
    assert mail.has_defects is True


def test_parser_built_message_gives_the_same_text():
    for name in ("empty-boundary", "nested-charset", "charset"):
        caller = mailparser.MailParser(
            _caller(name, email.policy.compat32)
        ).message_as_string
        built = mailparser.parse_from_bytes(RAW[name]).message_as_string
        assert caller == built


def test_attached_empty_boundary_container_is_not_rewritten():
    message = _caller("attached-empty-boundary", email.policy.compat32)
    mail = mailparser.MailParser(message)
    mail.parse()

    payload = mail.attachments[0]["payload"]

    assert "===============" not in payload
    assert list(message.walk())[1]["content-type"] == (
        'multipart/mixed; boundary=""'
    )


def test_message_rfc822_attachment_is_flattened():
    message = _caller("rfc822", email.policy.compat32)
    mail = mailparser.MailParser(message)
    mail.parse()

    assert mail.message_as_string.count("Subject: inner") == 1
    assert mail.mail_json.encode("utf-8")


@pytest.mark.parametrize("binary", [False, True])
def test_budgeted_flattening_of_a_converted_copy(binary):
    message = _caller("nested-charset", email.policy.compat32)
    copy = RecoveringMessage.flattening_copy(message)
    budget = SerializationBudget(list(copy.walk()))

    result = bounded_flatten(copy, budget, binary=binary)

    assert result
    assert _wire(message) == _wire(
        _caller("nested-charset", email.policy.compat32)
    )


def test_failed_budgeted_pass_is_still_debited():
    message = _caller("nested-charset", email.policy.compat32)
    budget = SerializationBudget(list(message.walk()))
    before = budget.characters

    assert as_string_safe(message, budget=budget)

    assert budget.characters < before


def test_flattening_copy_shape():
    message = _caller("attached-charset", email.policy.compat32)
    copy = RecoveringMessage.flattening_copy(message)

    parts = list(copy.walk())
    sources = list(message.walk())

    assert len(parts) == len(sources)
    for part, source in zip(parts, sources):
        assert type(part) is RecoveringMessage
        assert part.policy is RECOVERING_POLICY
        assert part is not source
        assert list(part.raw_items()) == list(source.raw_items())
        assert part.get_default_type() == source.get_default_type()
    assert _payload(parts[-1]) is _payload(sources[-1])
    assert _payload(parts[0]) is not _payload(sources[0])
    assert RecoveringMessage.flattening_copy(copy) is copy


def test_flattening_copy_is_iterative():
    depth = sys.getrecursionlimit() * 2
    leaf = email.message_from_bytes(CHARSET_PART)
    message = leaf
    for _ in range(depth):
        container = email.message.Message()
        container["Content-Type"] = "multipart/mixed"
        container.set_payload([message])
        message = container

    copy = RecoveringMessage.flattening_copy(message)

    node = copy
    for _ in range(depth):
        node = _payload(node)[0]
    assert _payload(node) == _payload(leaf)


def test_raw_payload_of_a_caller_part_with_rfc2231_charset():
    message = _caller("charset", email.policy.compat32)

    assert raw_payload(message) == "caf\xe9\r\n"


def _boundaryless(texts=("one", "two"), content_type="multipart/mixed"):
    """A multipart of the caller whose Content-Type has no boundary."""
    outer = email.message.Message()
    outer["From"] = "b@example.com"
    outer["Content-Type"] = content_type
    for text in texts:
        part = email.message.Message()
        part["Content-Type"] = "text/plain"
        part.set_payload(text)
        outer.attach(part)
    return outer


def _mime_defects(mail):
    return [d for entry in mail.mime_tree for d in entry["defects"]]


def test_missing_boundary_is_written_as_the_empty_one_on_every_read():
    """RFC 2046 section 5.1.1: a multipart declares a boundary."""
    message = _boundaryless()
    mail = mailparser.MailParser(message)

    text = mail.message_as_string

    assert text == mail.message_as_string
    assert "===============" not in text
    assert text == (
        "From: b@example.com\nContent-Type: multipart/mixed\n\n"
        "--\nContent-Type: text/plain\n\none\n"
        "--\nContent-Type: text/plain\n\ntwo\n----\n"
    )
    assert message["Content-Type"] == "multipart/mixed"
    assert message.get_boundary() is None
    assert "MimeHeaderDefect" in mail.defects_categories
    assert mail.has_defects is True
    assert mail.mail["defects"] == [
        {
            "mime-headers": [
                "MimeHeaderDefect: part 0, invalid-boundary-parameter: missing"
            ]
        }
    ]
    assert _mime_defects(mail) == ["MimeHeaderDefect"]


def test_attached_missing_boundary_container_is_stable():
    inner = _boundaryless(content_type="multipart/mixed")
    outer = email.message.Message()
    outer["From"] = "o@example.com"
    outer["Content-Type"] = "multipart/mixed; boundary=o"
    inner["Content-Disposition"] = "attachment; filename=f.eml"
    outer.set_payload([inner])
    mail = mailparser.MailParser(outer)

    first = mail.attachments[0]
    second = mailparser.MailParser(outer).attachments[0]

    assert "===============" not in first["payload"]
    assert first["payload"] == mail.attachments[0]["payload"]
    assert first["payload"] == second["payload"]
    assert (
        first["content_transfer_encoding"]
        == second["content_transfer_encoding"]
    )
    assert inner["Content-Type"] == "multipart/mixed"
    assert "invalid-boundary-parameter: missing" in str(mail.defects)


def test_nested_missing_boundaries_are_each_reported():
    outer = _boundaryless(texts=())
    outer.attach(_boundaryless(texts=("x",)))
    outer.attach(_boundaryless(texts=("y",)))
    mail = mailparser.MailParser(outer)

    text = mail.message_as_string

    assert text == mail.message_as_string
    assert "===============" not in text
    assert text.count("invalid") == 0
    details = [
        detail for item in mail.defects for detail in item["mime-headers"]
    ]
    assert details == [
        f"MimeHeaderDefect: part {n}, invalid-boundary-parameter: missing"
        for n in (0, 1, 3)
    ]


def test_missing_boundary_container_with_refused_charset():
    """The hand-written path writes the same delimiters."""
    outer = _boundaryless(texts=())
    refused = email.message.Message()
    refused["Content-Type"] = "text/plain; charset*=utf-8''utf-8"
    refused["Content-Transfer-Encoding"] = "8bit"
    refused.set_payload("caf\xe9")
    outer.attach(refused)
    mail = mailparser.MailParser(outer)

    text = mail.message_as_string

    assert text == mail.message_as_string
    assert text.splitlines()[3] == "--"
    assert text.endswith("\n----\n")
    assert outer["Content-Type"] == "multipart/mixed"


def test_wire_multipart_without_boundary_keeps_its_parser_defect():
    mail = mailparser.parse_from_bytes(
        b"From: a@b.example\r\nContent-Type: multipart/mixed\r\n\r\nx\r\n"
    )

    assert "NoBoundaryInMultipartDefect" in mail.defects_categories
    assert "invalid-boundary-parameter: missing" not in str(mail.defects)
