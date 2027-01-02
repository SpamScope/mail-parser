"""Stored RFC 6532 fields, policy values and decoded text stay distinct."""

import email.headerregistry
import email.policy
import json
import subprocess
import sys
from email.header import Header

import pytest
from parse_routes import PARSE_ROUTES, parse_route

import mailparser

_PREFIX = (
    b"Date: Thu, 01 Oct 2026 12:00:00 +0000\r\n"
    b"From: a@example.org\r\nSubject: "
)


def _raw_array(value):
    """Check that raw JSON is text and safe for UTF-8 output."""
    assert isinstance(value, str)
    return json.loads(value.encode("utf-8"))


@pytest.mark.parametrize("value", ["Cafe", "Café"])
@pytest.mark.parametrize("route", [*PARSE_ROUTES, "caller", "cli"])
def test_utf8_subject_routes(route, value, tmp_path):
    """Only the header views need repairing, never the stored octets."""
    octets = b"Caf\xc3\xa9" if value == "Café" else b"Cafe"
    raw = _PREFIX + octets + b"\r\n\r\nHello"
    if route == "cli":
        result = subprocess.run(
            [sys.executable, "-m", "mailparser", "--stdin", "--json"],
            input=raw,
            capture_output=True,
            check=True,
            timeout=10,
        )
        data = json.loads(result.stdout)
        assert data["subject"] == value
        assert data["body"] == "Hello"
        assert data["has_defects"] is False
        return
    if route == "caller":
        mail = mailparser.MailParser(email.message_from_bytes(raw))
    else:
        mail = parse_route(raw, route, tmp_path / "subject.eml")
    assert mail.message is not None
    stored = dict(mail.message.raw_items())["Subject"]
    assert stored.encode("utf-8", "surrogateescape") == octets
    assert mail.body == "Hello"
    assert not mail.has_defects
    assert mail.header_decoding_defects == []
    assert json.loads(mail.mail_json)["subject"] == value
    assert json.loads(mail.mail_partial_json)["subject"] == value
    assert (
        mail.subject,
        mailparser.get_header(mail.message, "Subject"),
        _raw_array(mail.subject_raw),
    ) == (value, value, [value])


@pytest.mark.parametrize(
    "policy", [email.policy.compat32, email.policy.default, email.policy.SMTP]
)
@pytest.mark.parametrize("as_bytes", [True, False])
def test_stored_subject_survives_policy_and_reparse(policy, as_bytes):
    """Keep repeated folds (obs-FWS), spelling and RFC 2047 words."""
    first = "Cafe\u0301\r\n \r\n\tmenu"
    word = "=?utf-8?Q?Caf=C3=A9?="
    suffix = f"{first}\r\nX-Note: naïve\r\nsUBJECT: {word}\r\n\r\nHello"
    text = _PREFIX.decode() + suffix
    if as_bytes:
        message = email.message_from_bytes(text.encode(), policy=policy)
    else:
        message = email.message_from_string(text, policy=policy)
    original = list(message.raw_items())
    mail = mailparser.MailParser(message)
    for _ in range(2):
        assert mail.subject == ["Café \tmenu", "Café"]
        assert _raw_array(mail.subject_raw) == [first, word]
        assert _raw_array(mail.x_note_raw) == ["naïve"]
        assert mail.x_note == "naïve"
        assert not mail.has_defects
        assert mail.mime_tree[0]["defects"] == []
        assert mail.message is message
        assert message.policy is policy
        assert list(message.raw_items()) == original
        mail.parse()


@pytest.mark.parametrize(
    "policy",
    [email.policy.compat32, email.policy.default, email.policy.EmailPolicy()],
)
def test_invalid_octets_keep_diagnostics_and_distinct_raw_text(policy):
    """Invalid UTF-8 keeps both octets and occurrence diagnostics."""
    raw = _PREFIX + b"\xfe\r\nSubject: \xff\r\nSubject: ok\r\n\r\nHello"
    message = email.message_from_bytes(raw, policy=policy)
    before = list(message.raw_items())
    mail = mailparser.MailParser(message)
    assert mail.has_defects
    assert mail.subject == [r"\udcfe", r"\udcff", "ok"]
    assert mail.header_decoding_defects == [
        {
            "reason": "invalid-encoded-word",
            "raw": value,
            "header": "subject",
            "part": 0,
            "occurrence": index,
            "recovered": True,
        }
        for index, value in enumerate(mail.subject[:2])
    ]
    assert _raw_array(mail.subject_raw) == [r"\xfe", r"\xff", "ok"]
    assert mailparser.get_header(message, "subject") == mail.subject
    assert list(message.raw_items()) == before


def test_failed_word_and_non_octet_surrogate_stay_literal():
    """A failed word cannot erase its neighbours or hide its defect."""
    word = "=?no-such-codec?q?test?="
    mail = mailparser.parse_from_string(
        f"Subject: {word}\r\nSubject: \ud800\r\nSubject: Café\r\n\r\n"
    )
    expected = [word, r"\ud800", "Café"]
    assert mail.subject == expected
    assert mailparser.get_header(mail.message, "subject") == expected
    assert _raw_array(mail.subject_raw) == expected
    assert [d["raw"] for d in mail.header_decoding_defects] == expected[:2]
    assert mail.has_defects


@pytest.mark.parametrize(
    "header", [Header("Café", charset=c) for c in ("unknown-8bit", "utf-8")]
)
def test_caller_header_and_custom_fetch_remain_distinct(header):
    """A custom policy controls fetching, the stored value controls raw."""

    class CustomPolicy(email.policy.Compat32):
        def header_fetch_parse(self, name, value):
            if name.lower() == "subject":
                return "custom"
            return super().header_fetch_parse(name, value)

    message = email.message_from_bytes(
        _PREFIX + b"Caf\xc3\xa9\r\n\r\nHello", policy=CustomPolicy()
    )
    message["X-Note"] = header
    mail = mailparser.MailParser(message)
    assert mailparser.get_header(message, "subject") == "custom"
    assert mailparser.get_header(message, "x-note") == "Café"
    assert _raw_array(mail.x_note_raw) == ["Café"]
    assert dict(message.raw_items())["X-Note"] is header
    assert mail.subject == "Café"
    assert _raw_array(mail.subject_raw) == ["Café"]


def test_indexed_raw_views_do_not_drive_attribution(monkeypatch):
    """Reading stored text cannot change hop trust or address choice."""
    raw = (
        "Received: from host (rdns [8.8.8.8]) by Café.example; "
        "Thu, 01 Oct 2026 12:00:00 +0000\r\n"
        "From: Zoë <a@example.org>\r\nFrom: b@example.org\r\n"
        "Subject: Café\r\nSubject_raw: stored\r\nBody: header\r\n\r\nHello"
    )
    mail = mailparser.parse_from_bytes(raw.encode())
    assert "by Café.example" in mailparser.get_header(mail.message, "Received")
    assert mailparser.get_header(mail.message, "from") == [
        "Zoë <a@example.org>",
        "b@example.org",
    ]

    def forbidden(*args):
        pytest.fail("the header index was bypassed")

    ascii_mail = mailparser.parse_from_bytes(
        raw.replace("Café.example", "mx.example").encode()
    )
    for parsed in (mail, ascii_mail):
        monkeypatch.setattr(parsed.message, "raw_items", forbidden)
        monkeypatch.setattr(parsed.message, "get_all", forbidden)
    for _ in range(2):
        assert mail.get_server_ipaddress("Café.example") is None
        assert mail.get_server_ipaddress(".example") is None
        assert ascii_mail.get_server_ipaddress("mx.example") == "8.8.8.8"
        assert mail.from_ == [("Zoë", "a@example.org")]
        assert _raw_array(mail.from_raw) == [
            "Zoë <a@example.org>",
            "b@example.org",
        ]
        assert mail.mail["subject_raw"] == "stored"
        assert mail.body == "Hello"
        assert mail.mail["body"] == "Hello"
        assert _raw_array(mail.subject_raw) == ["Café"]
        assert _raw_array(mail.missing_raw) == []


@pytest.mark.parametrize("value", ["Café", "Café \ufffd"])
def test_custom_header_factory_preserves_literal_replacement(value):
    """A literal U+FFFD does not supersede a caller's header factory."""

    def custom(name, source):
        return "CUSTOM: " + email.policy.default.header_factory(name, source)

    policy = email.policy.default.clone(header_factory=custom)
    _assert_custom_subject(policy, value)


def test_inherited_compat32_recovers_utf8():
    """A policy that inherits the standard fetch keeps UTF-8 recovery."""

    class OrdinaryPolicy(email.policy.Compat32):
        pass

    message = email.message_from_bytes(
        _PREFIX + "Café".encode() + b"\r\n\r\n", policy=OrdinaryPolicy()
    )
    assert mailparser.get_header(message, "subject") == "Café"


def test_custom_registry_controls_decoded_subject():
    """A custom field in an ordinary registry controls its display."""

    class CustomSubject(
        email.headerregistry.UnstructuredHeader,
        email.headerregistry.BaseHeader,
    ):
        @classmethod
        def parse(cls, value, kwds):
            super().parse(value, kwds)
            kwds["decoded"] = "CUSTOM: " + kwds["decoded"]

    registry = email.headerregistry.HeaderRegistry()
    registry.map_to_type("Subject", CustomSubject)
    policy = email.policy.default.clone(header_factory=registry)
    value = "Café \ufffd"
    _assert_custom_subject(policy, value)


def _assert_custom_subject(policy, value):
    message = email.message_from_bytes(
        _PREFIX + value.encode() + b"\r\n\r\nHello", policy=policy
    )
    assert message["Subject"] == "CUSTOM: " + value
    assert mailparser.get_header(message, "subject") == message["Subject"]
    assert _raw_array(mailparser.MailParser(message).subject_raw) == [value]
