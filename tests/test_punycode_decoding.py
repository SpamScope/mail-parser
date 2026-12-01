"""A sender-chosen ``punycode`` charset is never used to decode text.

The stdlib decoder copies the whole text once per inserted character
(CWE-407), so a parameter or an encoded word of a few hundred KB takes
seconds.  RFC 3492 defines a label encoding, not a message charset
(RFC 2978, RFC 2047 section 2, RFC 2231 section 4): it is treated as a
charset that names no codec, in every position, with its aliases.
"""

import base64
import encodings.punycode
import time
import urllib.parse

import pytest

import mailparser
from mailparser.utils import checked_charset

SMALL = 160_000
BIG = 320_000
# Code points that keep the punycode decoder inserting, one by one.
SPREAD = "".join(chr(c) for c in range(0x2000, 0x200B)) + "\u0085 "


def _punycode(size):
    text = "a" + (SPREAD * (size // len(SPREAD) + 1))[:size]
    return text, text.encode("punycode")


def _pct(octets):
    return urllib.parse.quote_from_bytes(octets, safe="").encode()


def _parse(raw, entry):
    if entry == "bytes":
        return mailparser.parse_from_bytes(raw)
    return mailparser.parse_from_string(raw.decode("latin-1"))


def _timed(raw, entry):
    started = time.perf_counter()
    mail = _parse(raw, entry)
    mail.mail_json
    mail.message_as_string
    return mail, time.perf_counter() - started


def _filename(size):
    _, octets = _punycode(size)
    return (
        b"From: a@example.com\r\n"
        b"Content-Type: application/octet-stream; name=x\r\n"
        b"Content-Disposition: attachment; filename*=punycode''"
        + _pct(octets)
        + b"\r\n\r\nQUFB\r\n"
    )


def _boundary(size):
    _, octets = _punycode(size)
    return (
        b"From: a@example.com\r\n"
        b"Content-Type: multipart/mixed; boundary*=punycode''"
        + _pct(octets)
        + b"\r\n\r\n--a\r\nContent-Type: text/plain\r\n\r\nx\r\n--a--\r\n"
    )


def _subject(size):
    _, octets = _punycode(size)
    return (
        b"From: a@example.com\r\nSubject: =?punycode?b?"
        + base64.b64encode(octets)
        + b"?=\r\n\r\nx\r\n"
    )


def _from(size):
    _, octets = _punycode(size // 8)
    return (
        b"From: =?PunyCode?b?"
        + base64.b64encode(octets)
        + b"?= <a@example.com>\r\n\r\nx\r\n"
    )


def _payload(size):
    return (
        b"From: a@example.com\r\n"
        b"Content-Type: text/plain; charset=punycode\r\n"
        b"Content-Transfer-Encoding: 8bit\r\n\r\n" + b"\xe9" * size + b"\r\n"
    )


BUILDERS = {
    "filename": _filename,
    "boundary": _boundary,
    "subject": _subject,
    "from": _from,
    "payload": _payload,
}


@pytest.mark.parametrize("entry", ["bytes", "str"])
@pytest.mark.parametrize("position", sorted(BUILDERS))
def test_cost_does_not_grow_with_a_punycode_charset(position, entry):
    """Doubling the value costs about twice, never the square.

    Only the ratio is checked: the time one size takes depends on the
    interpreter and on the coverage tracer, which multiplies the cost
    of the header scans several times in CI.
    """
    build = BUILDERS[position]
    _, small = _timed(build(SMALL), entry)
    _, big = _timed(build(BIG), entry)
    assert big < max(small, 0.05) * 3


@pytest.mark.parametrize("entry", ["bytes", "str"])
@pytest.mark.parametrize("position", sorted(BUILDERS))
def test_punycode_decoder_is_never_called(position, entry, monkeypatch):
    """The quadratic stdlib decoder never sees a sender-chosen value."""
    calls = []

    def counting(*args, **kwargs):
        calls.append(args)
        raise AssertionError("punycode_decode was called")

    monkeypatch.setattr(encodings.punycode, "punycode_decode", counting)
    mail = _parse(BUILDERS[position](SMALL), entry)
    mail.mail_json
    mail.message_as_string
    assert calls == []
    assert mail.parser_error_defects == []


def _details(mail, key):
    return [d for entry in mail.defects for d in entry.get(key, [])]


@pytest.mark.parametrize("entry", ["bytes", "str"])
def test_filename_is_recovered_as_text_with_a_defect(entry):
    raw = (
        b"From: a@example.com\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename*=PunyCode''ab%C3%A9\r\n"
        b"\r\nQUFB\r\n"
    )
    mail = _parse(raw, entry)
    assert [a["filename"] for a in mail.attachments] == ["ab\xc3\xa9"]
    assert any(
        "invalid-filename-charset" in d for d in _details(mail, "mime-headers")
    )
    assert mail.parser_error_defects == []


@pytest.mark.parametrize("entry", ["bytes", "str"])
def test_boundary_is_read_as_latin1_with_a_defect(entry):
    raw = (
        b"From: a@example.com\r\n"
        b"Content-Type: multipart/mixed; boundary*=punycode''BB\r\n\r\n"
        b"--BB\r\nContent-Type: text/plain\r\n\r\nfirst\r\n"
        b"--BB\r\nContent-Type: text/plain\r\n\r\nsecond\r\n--BB--\r\n"
    )
    mail = _parse(raw, entry)
    assert [p.strip() for p in mail.text_plain] == ["first", "second"]
    assert any(
        "invalid-boundary-parameter" in d
        for d in _details(mail, "mime-headers")
    )


@pytest.mark.parametrize("entry", ["bytes", "str"])
def test_encoded_word_stays_literal_and_names_punycode(entry):
    raw = (
        b"From: a@example.com\r\nSubject: =?punycode?q?abc-?=\r\n"
        b"X-Next: ok\r\n\r\nx\r\n"
    )
    mail = _parse(raw, entry)
    assert mail.subject == "=?punycode?q?abc-?="
    assert mail.x_next == "ok"
    assert mail.header_decoding_defects[0]["reason"] == "invalid-encoded-word"
    assert any(
        "invalid-encoded-word: punycode-charset;" in d
        for d in _details(mail, "header-decoding")
    )


@pytest.mark.parametrize("entry", ["bytes", "str"])
def test_address_display_word_stays_literal(entry):
    raw = (
        b"From: =?punycode?q?abc-?= <a@example.com>, b@example.com\r\n"
        b"\r\nx\r\n"
    )
    mail = _parse(raw, entry)
    assert mail.from_ == [
        ("=?punycode?q?abc-?=", "a@example.com"),
        ("", "b@example.com"),
    ]
    assert [d["reason"] for d in mail.address_header_defects] == [
        "invalid-encoded-word"
    ]


@pytest.mark.parametrize("entry", ["bytes", "str"])
def test_payload_charset_falls_back_to_utf8(entry):
    raw = (
        b"From: a@example.com\r\n"
        b"Content-Type: text/plain; charset=punycode\r\n"
        b"Content-Transfer-Encoding: 8bit\r\n\r\ncaf\xc3\xa9\r\n"
    )
    mail = _parse(raw, entry)
    # The str entry point reads the same octets as Latin-1 text.
    assert (
        mail.body == {"bytes": "caf\xe9\r\n", "str": "caf\xc3\xa9\r\n"}[entry]
    )
    assert any(
        "invalid-charset-parameter" in d
        for d in _details(mail, "mime-headers")
    )


@pytest.mark.parametrize("name", ["punycode", "PunyCode", "PUNYCODE"])
def test_checked_charset_refuses_punycode_in_any_case(name):
    with pytest.raises(LookupError, match="punycode"):
        checked_charset(name)


def test_other_codecs_still_pass():
    for name in ("utf-8", "idna", "x-unknown"):
        assert checked_charset(name) == name


def test_idna_still_decodes():
    """Refusing punycode leaves the idna codec, which is linear, usable."""
    label = "caf\u00e9".encode("idna").decode("ascii")
    raw = (
        f"From: a@example.com\r\nSubject: =?idna?q?{label}?=\r\n\r\nx\r\n"
    ).encode()
    mail = _parse(raw, "str")
    assert mail.subject == "caf\u00e9"
    assert mail.parser_error_defects == []
    assert "invalid-encoded-word" not in mail.mail_json
