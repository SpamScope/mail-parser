"""Attachment payloads must encode as UTF-8.

``parse_from_string()`` accepts a str that a caller decoded with
``json.loads()`` or ``bytes.decode("utf-8", "surrogateescape")``, so it
can hold surrogates (RFC 3629 section 3 excludes them from UTF-8, and
RFC 6532 section 3.2 allows only UTF-8 text in a header).  A message
parsed from bytes carries the octets that are not UTF-8 as surrogate
escapes.  Two values carried them into ``mail`` and ``mail_json``,
where a consumer cannot encode them:

- the wire text of a base64 attachment, whose original stays in
  ``mail.message``;
- the text of an attached container (``multipart/*`` or
  ``message/rfc822``), flattened from its parts.

The base64 payload gets U+FFFD, which is outside the base64 alphabet
(RFC 2045 section 6.8): a consumer that decodes the ``payload`` field
gets the octets ``write_attachments()`` writes.  Container text shows
a surrogate as an escape, as headers do.  Both report
``PayloadEncodingDefect``.
"""

import base64
import itertools
import json
import pathlib
import re
import sys

import pytest

import mailparser
from mailparser.structure import render_structure
from mailparser.utils import decode_base64_payload

MAILS = pathlib.Path(__file__).parent / "mails"
FIXTURE = MAILS / "mail_malformed_9"
FORWARDED = MAILS / "mail_malformed_11"

HEADERS = (
    "From: sender@example.com\r\n"
    "To: victim@example.com\r\n"
    "Subject: test\r\n"
    "Date: Mon, 30 Nov 2026 19:00:00 +0100\r\n"
    "Message-ID: <t@example.com>\r\n"
    "MIME-Version: 1.0\r\n"
)
ATTACHMENT = 'Content-Disposition: attachment; filename="f.bin"\r\n'

SURROGATES = ["\ud800", "\udfff", "Caf\u00e9\udcff", "\udabc"]
# What the bytes of an invalid octet become in a message parsed from bytes.
OCTET_ESCAPES = ["\udcff", "Caf\u00e9\udcff", "\udc80\udcc3"]
ENCODINGS = ["base64", "quoted-printable", "7bit", "8bit", "binary"]
OUTPUTS = [
    "mail_json",
    "mail_partial_json",
    "headers_json",
    "mime_tree_json",
    "attachments_json",
    "text_plain_json",
    "text_html_json",
    "text_not_managed_json",
    "body",
]
# From a str every kind reports the defect with every transfer encoding:
# a container is flattened, a base64 leaf keeps its wire text and any
# other leaf is decoded by the email package, which rewrites a surrogate
# that stands for no octet.
CONTAINERS = ("rfc822", "rfc822_header", "container", "container_body")
BASE64_LEAVES = ("text_attachment", "binary_attachment")
KINDS = (*BASE64_LEAVES, "inline", *CONTAINERS)


def _message(mail):
    message = mail.message
    assert message is not None
    return message


def _leaf(content_type, encoding, body, disposition):
    return (
        f"Content-Type: {content_type}\r\n{disposition}"
        f"Content-Transfer-Encoding: {encoding}\r\n\r\n{body}\r\n"
    )


def _part(kind, encoding, surrogate):
    if kind == "text_attachment":
        return _leaf("text/plain", encoding, f"QUJD{surrogate}", ATTACHMENT)
    if kind == "binary_attachment":
        return _leaf(
            "application/pdf", encoding, f"QUJD{surrogate}", ATTACHMENT
        )
    if kind == "inline":
        return _leaf("text/plain", encoding, f"abc {surrogate}", "")
    if kind == "rfc822":
        return (
            f"Content-Type: message/rfc822\r\n{ATTACHMENT}"
            f"Content-Transfer-Encoding: {encoding}\r\n\r\n"
            f"From: a@b.example\r\nSubject: in {surrogate}\r\n\r\n"
            f"body {surrogate}\r\n"
        )
    if kind == "rfc822_header":
        return (
            f"Content-Type: message/rfc822\r\n{ATTACHMENT}\r\n"
            "From: a@b.example\r\nSubject: in\r\n"
            f"Content-Type: text/plain; charset={surrogate}\r\n"
            f"Content-Transfer-Encoding: {encoding}\r\n\r\n"
            f"body {surrogate}\r\n"
        )
    charset = f"; charset={surrogate}" if kind == "container" else ""
    return (
        f'Content-Type: multipart/mixed; boundary="inner"\r\n{ATTACHMENT}\r\n'
        f"--inner\r\nContent-Type: text/plain{charset}\r\n"
        f"Content-Transfer-Encoding: {encoding}\r\n\r\n"
        f"hidden {surrogate}\r\n--inner--\r\n"
    )


def _mail_text(kind, encoding, surrogate):
    return (
        f'{HEADERS}Content-Type: multipart/mixed; boundary="outer"\r\n\r\n'
        "--outer\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
        f"--outer\r\n{_part(kind, encoding, surrogate)}--outer--\r\n"
    )


def _assert_encodable(mail):
    for name in OUTPUTS:
        value = getattr(mail, name)
        if not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False)
        value.encode("utf-8")
    render_structure(mail).encode("utf-8")


def _written(mail, tmp_path):
    mail.write_attachments(str(tmp_path))
    (written,) = tmp_path.iterdir()
    return written.read_bytes()


def _defect_entries(mail):
    return [
        text
        for defect in mail.defects
        for texts in defect.values()
        for text in texts
        if text.startswith("PayloadEncodingDefect:")
    ]


def _assert_replacement(mail, replaced):
    assert ("PayloadEncodingDefect" in mail.defects_categories) is replaced
    if replaced:
        assert mail.has_defects is True
        entries = _defect_entries(mail)
        assert any("part 2," in entry for entry in entries)
        for entry in entries:
            assert "Original bytes remain in the MIME part." in entry


@pytest.mark.parametrize("surrogate", SURROGATES)
@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("kind", KINDS)
def test_every_output_encodes_as_utf8(kind, encoding, surrogate):
    mail = mailparser.parse_from_string(_mail_text(kind, encoding, surrogate))
    _assert_encodable(mail)
    _assert_replacement(mail, True)


@pytest.mark.parametrize("octets", OCTET_ESCAPES)
@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("kind", KINDS)
def test_every_output_encodes_as_utf8_from_bytes(kind, encoding, octets):
    """The email package replaces the octets of every part but three kinds.

    A leaf is decoded with U+FFFD.  A container is flattened by the
    generator, which writes a header as it is stored: the escapes of a
    header, and of a body without a charset, stay in the text, which
    becomes the base64 of the wire octets.  The ``container_body``
    kind holds no escape in a header or a body without a charset.
    """
    raw = _mail_text(kind, encoding, octets).encode("utf-8", "surrogateescape")
    mail = mailparser.parse_from_bytes(raw)
    _assert_encodable(mail)
    replaced = kind in ("rfc822", "rfc822_header", "container")
    _assert_replacement(mail, replaced)
    assert len(_defect_entries(mail)) == int(replaced)


@pytest.mark.parametrize("surrogate", SURROGATES)
@pytest.mark.parametrize("kind", BASE64_LEAVES)
def test_base64_payload_decodes_to_the_written_file(kind, surrogate, tmp_path):
    mail = mailparser.parse_from_string(_mail_text(kind, "base64", surrogate))
    (attachment,) = mail.attachments
    payload = attachment["payload"]
    assert "\ufffd" in payload
    assert not any("\ud800" <= char <= "\udfff" for char in payload)
    written = _written(mail, tmp_path)
    assert decode_base64_payload(payload) == written
    if surrogate != "Caf\u00e9\udcff":
        # Its letters leave the base64 text without its padding.
        assert base64.b64decode(payload.encode("utf-8")) == written


def test_escape_text_would_have_changed_the_octets(tmp_path):
    """``\\udabc`` is base64 text: the payload must not carry it."""
    mail = mailparser.parse_from_string(
        _mail_text("binary_attachment", "base64", "\udabc")
    )
    (attachment,) = mail.attachments
    assert attachment["payload"] == "QUJD\ufffd"
    assert _written(mail, tmp_path) == b"ABC"
    assert decode_base64_payload("QUJDudabc") != b"ABC"


def test_original_remains_in_the_message():
    mail = mailparser.parse_from_string(
        _mail_text("binary_attachment", "base64", "\udabc")
    )
    assert "QUJD\udabc" in _message(mail).get_payload()[1].get_payload()
    assert "\udabc" in mail.message_as_string


def test_container_text_shows_the_surrogate_as_an_escape():
    mail = mailparser.parse_from_string(
        _mail_text("container", "7bit", "\udfff")
    )
    (attachment,) = mail.attachments
    assert attachment["payload"] == (
        'Content-Type: multipart/mixed; boundary="inner"\n'
        'Content-Disposition: attachment; filename="f.bin"\n\n--inner\n'
        "Content-Type: text/plain; charset=\\udfff\n"
        "Content-Transfer-Encoding: 7bit\n\nhidden \\udfff\n--inner--\n"
    )
    assert attachment["binary"] is False
    assert "PayloadEncodingDefect" in mail.mime_tree[2]["defects"]


def test_container_with_escaped_octets_is_published_as_their_base64():
    mail = mailparser.parse_from_string(
        _mail_text("container", "7bit", "caf\udcc3\udca9\udcff")
    )
    (attachment,) = mail.attachments
    assert attachment["binary"] is True
    assert attachment["content_transfer_encoding"] == "base64"
    octets = base64.b64decode(attachment["payload"])
    assert octets.endswith(b"hidden caf\xc3\xa9\xff\n--inner--\n")
    assert "PayloadEncodingDefect" in mail.mime_tree[2]["defects"]


def test_one_defect_per_replaced_payload():
    text = _mail_text("binary_attachment", "base64", "\udabc")
    other = _part("container", "7bit", "\ud800")
    text = text.replace("--outer--\r\n", f"--outer\r\n{other}--outer--\r\n")
    mail = mailparser.parse_from_string(text)
    entries = [
        text
        for defect in mail.defects
        for texts in defect.values()
        for text in texts
        if text.startswith("PayloadEncodingDefect:")
    ]
    # The base64 attachment, the container and the sub-part of the container.
    assert len(entries) == 3
    assert [a["binary"] for a in mail.attachments] == [True, False]


def test_payloads_that_encode_are_left_alone():
    mail = mailparser.parse_from_string(
        _mail_text("binary_attachment", "base64", "Caf\u00e9")
    )
    assert mail.attachments[0]["payload"] == "QUJDCaf\u00e9"
    assert mail.has_defects is False


def test_issue_base64_attachment_in_a_single_part_message():
    raw = json.loads(
        json.dumps(
            f'{HEADERS}Content-Type: application/pdf; name="report.pdf"\r\n'
            'Content-Disposition: attachment; filename="report.pdf"\r\n'
            "Content-Transfer-Encoding: base64\r\n\r\n"
            "JVBERi0xLjQK\udabc\r\n"
        )
    )
    mail = mailparser.parse_from_string(raw)
    assert mail.attachments[0]["payload"] == "JVBERi0xLjQK\ufffd\r\n"
    assert mail.has_defects is True
    _assert_encodable(mail)


def test_issue_container_with_a_surrogate_in_a_sub_part_header():
    mail = mailparser.parse_from_string(
        _mail_text("container", "7bit", "\udfff")
    )
    assert mail.has_defects is True
    _assert_encodable(mail)


def test_fixture_read_as_str(tmp_path):
    text = FIXTURE.read_text(encoding="utf-8", errors="surrogateescape")
    mail = mailparser.parse_from_string(text)
    _assert_encodable(mail)
    assert mail.has_defects is True
    assert mail.defects_categories == {"PayloadEncodingDefect"}
    (attachment,) = mail.attachments
    assert attachment["payload"] == "JVBERi0xLjQK\u00e9\ufffd"
    decoded = base64.b64decode(attachment["payload"].encode("utf-8"))
    assert decoded == b"%PDF-1.4\n"
    assert decoded == _written(mail, tmp_path)


def test_fixture_read_as_bytes_is_unchanged():
    mail = mailparser.parse_from_file(str(FIXTURE))
    _assert_encodable(mail)
    assert mail.has_defects is False
    assert mail.attachments[0]["payload"] == "JVBERi0xLjQK\ufffd\ufffd\ufffd"


@pytest.mark.parametrize("kind", ("rfc822_header", "container"))
def test_container_parsed_from_bytes_keeps_its_octets_as_base64(kind):
    raw = _mail_text(kind, "7bit", "\udcff").encode("utf-8", "surrogateescape")
    mail = mailparser.parse_from_bytes(raw)
    assert "PayloadEncodingDefect" in mail.defects_categories
    (attachment,) = mail.attachments
    assert attachment["binary"] is True
    assert b"\xff" in base64.b64decode(attachment["payload"])
    assert b"\xff" in mail.message_as_string.encode("utf-8", "surrogateescape")


@pytest.mark.parametrize("factory", ["parse_from_file", "parse_from_bytes"])
def test_forwarded_message_with_an_undecodable_sub_part(factory, tmp_path):
    """A container the generator refuses is written by hand."""
    if factory == "parse_from_file":
        mail = mailparser.parse_from_file(str(FORWARDED))
    else:
        mail = mailparser.parse_from_bytes(FORWARDED.read_bytes())
    _assert_encodable(mail)
    json.dumps(mail.mail, ensure_ascii=False).encode("utf-8")
    (attachment,) = mail.attachments
    assert attachment["filename"] == "forwarded.eml"
    if sys.version_info < (3, 11):
        # The generator of these releases writes the part as base64.
        return
    assert mail.has_defects is True
    assert "PayloadEncodingDefect" in mail.defects_categories
    assert attachment["binary"] is True
    assert attachment["content_transfer_encoding"] == "base64"
    octets = base64.b64decode(attachment["payload"])
    assert octets.endswith(b"\n\ncaf\xe9\n--inner--\n")
    (entry,) = _defect_entries(mail)
    assert "1 surrogate code point(s)" in entry
    assert mail.message_as_string.encode("utf-8", "surrogateescape").endswith(
        b"caf\xe9\n--inner--\n\n--outer--\n"
    )
    # The written file holds the octets the recipient received.
    assert _written(mail, tmp_path) == octets


def test_matrix_covers_every_kind():
    assert len(list(itertools.product(KINDS, ENCODINGS, SURROGATES))) == 140


LEAF_PARTS = ("attachment", "body")
TEXT_ENCODINGS = ("7bit", "8bit", "quoted-printable")


def _single_part(kind, encoding, text):
    disposition = (
        'Content-Disposition: attachment; filename="n.txt"\r\n'
        if kind == "attachment"
        else ""
    )
    return (
        f"{HEADERS}Content-Type: text/plain\r\n{disposition}"
        f"Content-Transfer-Encoding: {encoding}\r\n\r\n{text}\r\n"
    )


@pytest.mark.parametrize("encoding", TEXT_ENCODINGS)
@pytest.mark.parametrize("kind", LEAF_PARTS)
def test_text_part_rewritten_by_the_email_package_is_reported(kind, encoding):
    """The stdlib shows ``\\ud800`` as an escape; the defect says so."""
    raw = json.loads(json.dumps(_single_part(kind, encoding, "abc\ud800def")))
    mail = mailparser.parse_from_string(raw)
    assert mail.has_defects is True
    assert mail.defects_categories == {"PayloadEncodingDefect"}
    assert mail.mime_tree[0]["defects"] == ["PayloadEncodingDefect"]
    (entry,) = _defect_entries(mail)
    assert entry.startswith(
        "PayloadEncodingDefect: part 0, 1 non-ASCII code point(s)"
    )
    assert entry.endswith("Original bytes remain in the MIME part.")
    if kind == "attachment":
        (attachment,) = mail.attachments
        assert attachment["binary"] is True
        shown = base64.b64decode(attachment["payload"])
    else:
        assert mail.attachments == []
        shown = mail.text_plain[0].encode("utf-8")
    assert shown == b"abc\\ud800def\r\n"
    _assert_encodable(mail)
    assert "\ud800" in mail.message_as_string
    assert "\ud800" in _message(mail).get_payload()


def test_written_attachment_holds_the_shown_escape(tmp_path):
    mail = mailparser.parse_from_string(
        _single_part("attachment", "7bit", "abc\ud800def")
    )
    assert _written(mail, tmp_path) == b"abc\\ud800def\r\n"


def test_base64_body_with_a_surrogate_is_reported():
    mail = mailparser.parse_from_string(
        _single_part("body", "base64", "QUJD\ud800\r\nRA==")
    )
    assert "PayloadEncodingDefect" in mail.defects_categories
    _assert_encodable(mail)


@pytest.mark.parametrize("encoding", TEXT_ENCODINGS)
def test_octet_escapes_next_to_non_ascii_text_are_reported(encoding):
    """The email package cannot encode this text back to its octets."""
    mail = mailparser.parse_from_string(
        _single_part("attachment", encoding, "caf\u00e9 \udcff")
    )
    assert mail.defects_categories == {"PayloadEncodingDefect"}


@pytest.mark.parametrize("encoding", TEXT_ENCODINGS)
@pytest.mark.parametrize("kind", LEAF_PARTS)
def test_octet_escapes_from_bytes_are_no_defect(kind, encoding):
    raw = _single_part(kind, encoding, "abc\udcff\udc80def")
    mail = mailparser.parse_from_bytes(raw.encode("utf-8", "surrogateescape"))
    assert "PayloadEncodingDefect" not in mail.defects_categories
    if kind == "attachment":
        octets = base64.b64decode(mail.attachments[0]["payload"])
        assert octets == b"abc\xff\x80def\r\n"
    _assert_encodable(mail)


def test_nested_container_reports_every_part_it_rewrites():
    mail = mailparser.parse_from_string(_mail_text("rfc822", "7bit", "\ud800"))
    assert "PayloadEncodingDefect" in mail.defects_categories
    parts = {
        tree_part["index"]
        for tree_part in mail.mime_tree
        if "PayloadEncodingDefect" in tree_part["defects"]
    }
    assert 2 in parts and len(parts) >= 2


@pytest.mark.parametrize("from_bytes", (True, False))
@pytest.mark.parametrize("kind", LEAF_PARTS)
@pytest.mark.parametrize(
    "charset, body",
    (("utf-7", "+2AA-\udcff"), ("unicode_escape", "\\ud800\udcff")),
)
def test_charset_surrogates_are_no_defect(charset, body, kind, from_bytes):
    """A charset that makes surrogates from ASCII rewrites nothing."""
    raw = _single_part(kind, "7bit", body).replace(
        "Content-Type: text/plain",
        f"Content-Type: text/plain; charset={charset}",
    )
    if from_bytes:
        mail = mailparser.parse_from_bytes(
            raw.encode("utf-8", "surrogateescape")
        )
    else:
        mail = mailparser.parse_from_string(raw)
    assert "PayloadEncodingDefect" not in mail.defects_categories


LATIN1 = "Latin-1 octet(s) (U+0080..U+00FF)"
ESCAPES = (
    "\\uXXXX or \\UXXXXXXXX escape(s) (every other code point, "
    "surrogates included)"
)


@pytest.mark.parametrize("encoding", TEXT_ENCODINGS)
@pytest.mark.parametrize("kind", LEAF_PARTS)
@pytest.mark.parametrize(
    ("text", "escaped", "wire", "subject", "shown"),
    (
        (
            "price 100\u20ac",
            b"price 100\\u20ac\r\n",
            b"price 100\xe2\x82\xac\r\n",
            "1 non-ASCII code point(s)",
            f"1 {ESCAPES}",
        ),
        (
            "caf\u00e9",
            b"caf\xe9\r\n",
            b"caf\xc3\xa9\r\n",
            "1 non-ASCII code point(s)",
            f"1 {LATIN1}",
        ),
        (
            "caf\u00e9 \ud800",
            b"caf\xe9 \\ud800\r\n",
            None,
            "2 non-ASCII code point(s)",
            f"1 {LATIN1} and 1 {ESCAPES}",
        ),
        (
            "\udce9" * 5 + "\u20ac",
            b"\\udce9" * 5 + b"\\u20ac\r\n",
            None,
            "6 non-ASCII code point(s)",
            f"6 {ESCAPES}",
        ),
        (
            "smile \U0001f600",
            b"smile \\U0001f600\r\n",
            b"smile \xf0\x9f\x98\x80\r\n",
            "1 non-ASCII code point(s)",
            f"1 {ESCAPES}",
        ),
        (
            "\u00e9\u00e9",
            b"\xe9\xe9\r\n",
            b"\xc3\xa9\xc3\xa9\r\n",
            "2 non-ASCII code point(s)",
            f"2 {LATIN1}",
        ),
    ),
)
def test_non_ascii_str_payload_is_reported(
    kind, encoding, text, escaped, wire, subject, shown
):
    """A str payload is rewritten as escapes, bytes give the octets."""
    raw = _single_part(kind, encoding, text)
    mail = mailparser.parse_from_string(raw)
    assert mail.has_defects is True
    assert "PayloadEncodingDefect" in mail.defects_categories
    assert mail.mime_tree[0]["defects"].count("PayloadEncodingDefect") == 1
    (entry,) = _defect_entries(mail)
    assert entry == (
        f"PayloadEncodingDefect: part 0, {subject} are not octets of the "
        f"wire; shown as {shown}, as the email package decodes them. "
        "Original bytes remain in the MIME part."
    )
    _assert_encodable(mail)
    mail.mail_json.encode("utf-8")
    if kind == "attachment":
        (attachment,) = mail.attachments
        shown = base64.b64decode(attachment["payload"])
        assert shown == escaped
    else:
        assert mail.attachments == []
    assert mail.message_as_string.count(text) == 1
    if wire is not None and kind == "attachment":
        from_bytes = mailparser.parse_from_bytes(raw.encode("utf-8"))
        assert "PayloadEncodingDefect" not in from_bytes.defects_categories
        octets = base64.b64decode(from_bytes.attachments[0]["payload"])
        assert octets == wire


@pytest.mark.parametrize("encoding", TEXT_ENCODINGS)
@pytest.mark.parametrize("kind", LEAF_PARTS)
@pytest.mark.parametrize("text", ("plain ascii", "abc\udcff\udc80def"))
def test_ascii_and_escape_only_str_is_no_defect(kind, encoding, text):
    """The fast path: ASCII, or escapes that stand for octets."""
    mail = mailparser.parse_from_string(_single_part(kind, encoding, text))
    assert "PayloadEncodingDefect" not in mail.defects_categories
    assert _defect_entries(mail) == []


@pytest.mark.parametrize(
    "text",
    [
        "\u00e9",
        "a\u20acb",
        "\ud800\udce9\u00ff\u0100",
        "\U0001f600" * 3 + "x" + "\u00e9" * 2,
    ],
)
def test_wire_surrogate_count_is_the_one_of_every_code_point(text):
    """Counting by arithmetic gives what listing each code point gave."""
    listed = re.findall("[^\x00-\x7f]", text)
    octets = sum(c <= "\xff" for c in listed)
    raw = _single_part("body", "8bit", text)
    mail = mailparser.parse_from_string(raw)
    (entry,) = _defect_entries(mail)
    expected = f"{len(listed)} non-ASCII code point(s)"
    assert expected in entry
    assert (f"{octets} {LATIN1}" in entry) == bool(octets)
    assert (f"{len(listed) - octets} {ESCAPES}" in entry) == bool(
        len(listed) - octets
    )
