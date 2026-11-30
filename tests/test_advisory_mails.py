"""Replay the messages that reproduced each reported crash.

Each fixture under ``tests/mails`` raised outside the ``MailParserError``
hierarchy on the release it was reported against. The tests pin the
entry point the report used and the evidence the parse now records.
"""

import email
import email.policy
import os

import pytest

import mailparser

MAILS = os.path.join(os.path.dirname(__file__), "mails")


def _text(name):
    """Read a fixture the way a caller decoding bytes leniently does."""
    path = os.path.join(MAILS, name)
    with open(path, encoding="utf-8", errors="surrogateescape") as fp:
        return fp.read()


def _path(name):
    return os.path.join(MAILS, name)


def test_ghsa_62rp_lone_surrogate_in_address_header():
    """GHSA-62rp-xp3j-hv8g: ``parse_from_string`` raised UnicodeEncodeError.

    The ``\\xff`` octets next to ``é`` become ``\\udcff`` under
    ``surrogateescape``; the ``unknown-8bit`` Header the email package
    built for them refused to encode in ``get_addresses()`` and, through
    the charset parameter, inside ``get_content_type()``.
    """
    mail = mailparser.parse_from_string(_text("mail_malformed_4"))
    assert mail.from_ == [("Café\\udcff", "attacker@example.com")]
    assert mail.to == [("", "victim@example.com")]
    assert mail.has_defects
    assert {"AddressHeaderDefect", "MimeHeaderDefect"} <= set(
        mail.defects_categories
    )
    defect = mail.address_header_defects[0]
    assert defect["reason"] == "invalid-utf8"
    assert defect["header"] == "from"
    assert defect["raw"] == "Café\\udcff <attacker@example.com>"
    assert "surrogateescape" in mail.body
    mail.mail_json.encode("utf-8")
    # The bytes path reads the same file to the same result.
    control = mailparser.parse_from_file(_path("mail_malformed_4"))
    assert control.from_ == mail.from_
    assert control.address_header_defects == mail.address_header_defects


def test_ghsa_8wfc_undecodable_encoded_word_in_display_name():
    """GHSA-8wfc-rvjf-7xc3: both entry points raised HeaderParseError.

    RFC 2047 section 6.2: an encoded word that cannot be decoded is
    displayed as ordinary text.
    """
    for mail in (
        mailparser.parse_from_file(_path("mail_malformed_5")),
        mailparser.parse_from_string(_text("mail_malformed_5")),
    ):
        assert mail.from_ == [("=?utf-8?b?A?=", "attacker@example.com")]
        assert mail.to == [("=?utf-8?b?QUJDR?=", "victim@example.com")]
        assert mail.cc == [
            ("=?x-no-such-charset?q?Alice?=", "alice@example.com")
        ]
        assert mail.has_defects
        assert [
            (d["header"], d["reason"], d["recovered"])
            for d in mail.address_header_defects
        ] == [
            ("cc", "invalid-encoded-word", True),
            ("from", "invalid-encoded-word", True),
            ("to", "invalid-encoded-word", True),
        ]
        mail.mail_json.encode("utf-8")


@pytest.mark.parametrize("policy", ["compat32", "default", "SMTP"])
def test_caller_built_message_with_a_lone_surrogate(policy):
    """``MailParser(message)`` raised under ``email.policy.default``.

    The fixture carries U+D800 as CESU-8 (``\\xed\\xa0\\x80``); read with
    ``errors="surrogatepass"`` the str holds the lone surrogate, as a
    value ``json.loads()`` produced would. The header registry of the
    ``default`` and ``SMTP`` policies refused it in ``_build_header_index``.
    """
    path = os.path.join(MAILS, "mail_malformed_8")
    with open(path, encoding="utf-8", errors="surrogatepass") as fp:
        text = fp.read()
    assert "\ud800" in text
    message = email.message_from_string(
        text, policy=getattr(email.policy, policy)
    )
    mail = mailparser.MailParser(message)
    assert mail.message is message
    assert mail.subject == (
        "\\ud800 lone surrogate in a caller-built message (U+D800 as CESU-8)"
    )
    assert mail.from_ == [("", "sender@example.com")]
    assert [a["filename"] for a in mail.attachments] == ["�.txt"]
    assert mail.has_defects
    assert {"HeaderDecodeDefect", "MimeHeaderDefect"} <= set(
        mail.defects_categories
    )
    mail.mail_json.encode("utf-8")
    # The parser's own str entry point reads the same evidence.
    control = mailparser.parse_from_string(text)
    assert control.subject == mail.subject
    assert control.attachments == mail.attachments
