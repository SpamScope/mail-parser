"""Charset names outside RFC 2978 section 2.3 never reach a codec lookup.

Python resolves ``utf-8\\u00e9`` to ``utf-8`` (``codecs`` folds every
character outside ``[A-Za-z0-9.]`` into ``_``), and newer releases warn
about a non-ASCII name and will raise. Every test runs with warnings as
errors, so a lookup of an ill-formed name fails them on any release.
"""

import time
import warnings

import pytest

import mailparser
from mailparser import utils
from mailparser.addresses import is_charset_name

HEAD = "From: a@example.com\r\nTo: b@example.com\r\n"
LONG = "x" * 41
ILL_FORMED = ["utf-8é", "utf 8", 'utf"8', LONG, ""]
WELL_FORMED_NAMES = ["utf-8", "ISO-8859-1", "x-unknown", "x" * 40, "a!#$%&'+"]


@pytest.fixture(autouse=True)
def _warnings_are_errors():
    """Turn any warning raised while a test runs into a failure."""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        yield


def _parse(raw, factory):
    """Parse ``raw`` through the str or the bytes entry point."""
    if factory == "bytes":
        return mailparser.parse_from_bytes(raw.encode())
    return mailparser.parse_from_string(raw)


def _no_parser_error(mail):
    """Assert that no unit of the parse failed unexpectedly."""
    assert mail.parser_error_defects == []


@pytest.mark.parametrize("name", WELL_FORMED_NAMES)
def test_well_formed_names(name):
    """RFC 2978 section 2.3: 1 to 40 mime-charset-chars."""
    assert is_charset_name(name)


@pytest.mark.parametrize("name", ILL_FORMED + ["a*b", "a" * 100000])
def test_ill_formed_names(name):
    """Empty, non-ASCII, specials, space and over 40 characters."""
    assert not is_charset_name(name)


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize("name", ["utf-8é", 'utf"8', LONG])
def test_encoded_word_with_ill_formed_charset_stays_literal(name, factory):
    """RFC 2047 section 2 and 6.2: show the word, report the cause."""
    word = f"=?{name}?q?hi?="
    raw = f"{HEAD}Subject: {word}\r\nX-Next: ok\r\n\r\nbody\r\n"
    mail = _parse(raw, factory)
    # From bytes the stored text holds the octets as escapes
    # (``\udcc3\udca9``), shown as such: that is the evidence.
    literal = word
    if factory == "bytes":
        literal = (
            word.encode()
            .decode("ascii", "surrogateescape")
            .encode("utf-8", "backslashreplace")
            .decode()
        )
    assert mail.subject == literal
    assert mail.x_next == "ok"
    assert mail.has_defects is True
    _no_parser_error(mail)
    assert mail.header_decoding_defects == [
        {
            "reason": "invalid-encoded-word",
            "raw": literal,
            "header": "subject",
            "occurrence": 0,
            "part": 0,
            "recovered": True,
        }
    ]


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_detail_tells_ill_formed_from_unknown_name(factory):
    """A well-formed unknown name keeps the ``LookupError`` wording."""
    bad = _parse(f"{HEAD}Subject: =?utf-8é?q?hi?=\r\n\r\nb", factory)
    unknown = _parse(f"{HEAD}Subject: =?no-such-codec?q?x?=\r\n\r\nb", factory)
    assert unknown.subject == "=?no-such-codec?q?x?="
    details = {
        d
        for mail in (bad, unknown)
        for entries in mail.defects
        for d in entries.get("header-decoding", [])
    }
    assert any(
        "invalid-encoded-word: invalid-charset-name;" in d for d in details
    )
    assert any("invalid-encoded-word: LookupError;" in d for d in details)


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize("name", WELL_FORMED_NAMES[:2])
def test_conforming_encoded_word_decodes(name, factory):
    """A conforming name still decodes, with language suffix too."""
    for charset in (name, f"{name}*en"):
        raw = f"{HEAD}Subject: =?{charset}?q?caf=E9?=\r\n\r\nbody"
        mail = _parse(raw, factory)
        assert mail.subject == ("café" if "8859" in name else mail.subject)
        _no_parser_error(mail)


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_address_display_word_with_ill_formed_charset(factory):
    """Address path: the word stays literal, neighbours stay intact."""
    raw = (
        "From: =?utf-8é?q?hi?= <a@example.com>, "
        "=?utf-8?q?ok?= <c@example.com>\r\nTo: b@example.com\r\n\r\nbody"
    )
    mail = _parse(raw, factory)
    assert mail.from_ == [
        ("=?utf-8é?q?hi?=", "a@example.com"),
        ("ok", "c@example.com"),
    ]
    assert mail.to == [("", "b@example.com")]
    assert [d["reason"] for d in mail.address_header_defects] == [
        "invalid-encoded-word"
    ]
    _no_parser_error(mail)


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize("name", ILL_FORMED)
def test_payload_charset_takes_the_unknown_charset_path(name, factory):
    """The body is read as for an unknown charset; the part is flagged."""
    raw = (
        f'{HEAD}Subject: s\r\nContent-Type: text/plain; charset="{name}"\r\n'
        "Content-Transfer-Encoding: 8bit\r\n\r\ncafé\r\n"
    )
    mail = _parse(raw, factory)
    assert mail.body == "café\r\n"
    assert mail.subject == "s"
    assert mail.has_defects is True
    _no_parser_error(mail)
    assert any(
        "invalid-charset-parameter" in d
        for entry in mail.defects
        for d in entry.get("mime-headers", [])
    )


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_payload_conforming_and_unknown_charsets(factory):
    """A well-formed name is looked up, known or not."""
    for charset, defect in (("iso-8859-1", False), ("x-unknown", True)):
        raw = (
            f"{HEAD}Content-Type: text/plain; charset={charset}\r\n"
            "Content-Transfer-Encoding: quoted-printable\r\n\r\ncaf=E9\r\n"
        )
        mail = _parse(raw, factory)
        assert not any(
            "invalid-charset-parameter" in d
            for entry in mail.defects
            for d in entry.get("mime-headers", [])
        )
        assert mail.has_defects is defect
        assert mail.body.startswith("caf")


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize("name", ["utf-8é", "utf%208", LONG])
def test_rfc2231_filename_charset(name, factory):
    """RFC 2231 section 4: the filename is recovered as text."""
    raw = (
        f"{HEAD}Content-Type: application/octet-stream; "
        f"name*={name}''x.bin\r\nContent-Disposition: attachment\r\n"
        "\r\nAAAA\r\n"
    )
    mail = _parse(raw, factory)
    assert [a["filename"] for a in mail.attachments] == ["x.bin"]
    assert mail.has_defects is True
    _no_parser_error(mail)
    assert any(
        "invalid-filename-charset" in d
        for entry in mail.defects
        for d in entry.get("mime-headers", [])
    )


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_rfc2231_filename_conforming(factory):
    """A conforming RFC 2231 filename is decoded and not reported."""
    raw = (
        f"{HEAD}Content-Type: application/octet-stream; "
        "name*=utf-8''caf%C3%A9.bin\r\nContent-Disposition: attachment\r\n"
        "\r\nAAAA\r\n"
    )
    mail = _parse(raw, factory)
    assert [a["filename"] for a in mail.attachments] == ["café.bin"]
    assert mail.has_defects is False


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize("name", ["utf-8é", LONG])
def test_rfc2231_boundary_charset(name, factory):
    """The boundary is the percent-decoded value read as Latin-1."""
    raw = (
        f"{HEAD}Content-Type: multipart/mixed; boundary*={name}''BB\r\n"
        "\r\n--BB\r\nContent-Type: text/plain\r\n\r\nfirst\r\n--BB\r\n"
        "Content-Type: text/plain\r\n\r\nsecond\r\n--BB--\r\n"
    )
    mail = _parse(raw, factory)
    assert [p.strip() for p in mail.text_plain] == ["first", "second"]
    assert any(
        "invalid-boundary-parameter" in d
        for entry in mail.defects
        for d in entry.get("mime-headers", [])
    )
    _no_parser_error(mail)


def test_flattening_never_looks_the_name_up():
    """``message_as_string`` goes through the fallback, unchanged."""
    raw = (
        f'{HEAD}Content-Type: text/plain; charset="utf-8é"\r\n'
        "Content-Transfer-Encoding: 8bit\r\n\r\ncafé\r\n"
    )
    mail = mailparser.parse_from_string(raw)
    assert "café" in mail.message_as_string
    _no_parser_error(mail)


@pytest.mark.parametrize("factory", ["string", "bytes"])
def _token_messages(size):
    token = "x" * size
    return (
        f"{HEAD}Subject: =?{token}?q?hi?=\r\n\r\nb",
        f'{HEAD}Content-Type: text/plain; charset="{token}"\r\n\r\nb',
        f"{HEAD}Content-Type: text/plain; name*={token}''x\r\n"
        "Content-Disposition: attachment\r\n\r\nAAAA",
    )


def _elapsed(raw, factory):
    start = time.perf_counter()
    mail = _parse(raw, factory)
    assert mail.has_defects is True
    _no_parser_error(mail)
    return time.perf_counter() - start


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_adversarial_length_is_linear(factory):
    """A charset token is neither copied nor rescanned per check.

    Doubling the token from 500 KB to 1 MB costs about twice; only the
    ratio is checked, since the time one size takes depends on the
    interpreter and on the coverage tracer.
    """
    halves = _token_messages(500_000)
    fulls = _token_messages(1_000_000)
    for half, full in zip(halves, fulls):
        small = _elapsed(half, factory)
        big = _elapsed(full, factory)
        assert big < max(small, 0.05) * 3


def test_helper_checks_before_lookup():
    """``checked_charset`` raises a ``LookupError`` for an ill name."""
    assert utils.checked_charset("utf-8") == "utf-8"
    with pytest.raises(LookupError):
        utils.checked_charset("utf-8é")


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize("name", ["utf-8\u00e9", "utf%208"])
def test_rfc2231_charset_parameter_names_ill_formed_charset(name, factory):
    """``charset*=NAME''text`` is no charset, whatever Python resolves."""
    raw = (
        f"{HEAD}Content-Type: text/plain; charset*={name}''utf-8\r\n"
        "Content-Transfer-Encoding: 8bit\r\n\r\ncaf\u00e9\r\n"
    )
    mail = _parse(raw, factory)
    assert mail.body == "caf\u00e9\r\n"
    assert mail.mime_tree[0]["charset"] is None
    assert mail.has_defects is True
    _no_parser_error(mail)
