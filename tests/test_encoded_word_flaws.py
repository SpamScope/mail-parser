"""RFC 2047 encoded words that are read, but break the grammar."""

import json
import time

import pytest
from work_budget import bounded_address_work, bounded_text_work

import mailparser
from mailparser import utils
from mailparser.structure import render_structure

HEADERS = (
    "To: victim@example.com\r\n"
    "Date: Mon, 30 Nov 2026 19:00:00 +0100\r\n"
    "Message-ID: <t@example.com>\r\n"
    "MIME-Version: 1.0\r\n"
)
SPACED = "=?utf-8?b?QU JD?="
GLUED = "Pay=?utf-8?b?UGF5?=Pal"
CONTROL = "=?utf-8?b?AAAAAA==?="


def _parse(raw, factory):
    """Parse ``raw`` text through one of the two in-memory factories."""
    if factory == "bytes":
        return mailparser.parse_from_bytes(raw.encode())
    return mailparser.parse_from_string(raw)


def _message(sender, subject="test"):
    """Build a message from a From and a Subject value."""
    return f"From: {sender}\r\nSubject: {subject}\r\n{HEADERS}\r\nbody"


def _decoding(reason, raw, header="subject"):
    """Return the expected ``header_decoding_defects`` entry."""
    return {
        "reason": reason,
        "raw": raw,
        "header": header,
        "occurrence": 0,
        "part": 0,
        "recovered": True,
    }


def _address(reason, name, raw=None):
    """Return the expected ``address_header_defects`` entry."""
    return {
        "reason": reason,
        "raw": raw or f"{name} <sender@example.com>",
        "recovered": True,
        "candidates": [
            {"display_name": name, "address": "sender@example.com"}
        ],
        "header": "from",
        "occurrence": 0,
    }


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_spaced_encoded_text_stays_literal_and_is_reported(factory):
    """RFC 2047 sections 2 and 6.2; the stdlib would read ``ABC``."""
    mail = _parse(_message(f"{SPACED} <sender@example.com>", SPACED), factory)
    assert mail.from_ == [(SPACED, "sender@example.com")]
    assert mail.subject == SPACED
    assert mail.has_defects is True
    assert mail.address_header_defects == [
        _address("invalid-encoded-word", SPACED)
    ]
    assert mail.header_decoding_defects == [
        _decoding("invalid-encoded-word", SPACED)
    ]


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_glued_encoded_word_is_reported_in_both_paths(factory):
    """RFC 2047 section 5 (1) and (3); the recovered values are as before."""
    mail = _parse(_message(f"{GLUED} <sender@example.com>", GLUED), factory)
    assert mail.from_ == [(GLUED, "sender@example.com")]
    assert mail.subject == "PayPayPal"
    assert mail.address_header_defects == [
        _address("undelimited-encoded-word", GLUED)
    ]
    assert mail.header_decoding_defects == [
        _decoding("undelimited-encoded-word", GLUED)
    ]


@pytest.mark.parametrize(
    "name", ["=?utf-8?b?UGF5?=Pal", "Pal=?utf-8?b?UGF5?=", "a=?utf-8?q?b?=c"]
)
def test_glue_on_either_side_is_reported(name):
    """The word is checked against both neighbours."""
    mail = _parse(_message(f"{name} <sender@example.com>", name), "string")
    assert mail.from_ == [(name, "sender@example.com")]
    assert [d["reason"] for d in mail.address_header_defects] == [
        "undelimited-encoded-word"
    ]
    assert [d["reason"] for d in mail.header_decoding_defects] == [
        "undelimited-encoded-word"
    ]


@pytest.mark.parametrize(
    "subject",
    [
        "=?utf-8?b?QUJD?=",
        "a =?utf-8?b?QUJD?= b",
        "(=?utf-8?b?QUJD?=)",
        '"=?utf-8?b?QUJD?="',
        "=?utf-8?b?QUJD?=\r\n =?utf-8?b?QUJD?=",
        "=?utf-8?b?QUJD?=\t=?utf-8?q?x?=",
    ],
)
def test_delimited_words_have_no_defect(subject):
    """Words set off by white space, parentheses or quotes are clean."""
    mail = _parse(_message("a@example.com", subject), "string")
    assert mail.header_decoding_defects == []
    assert mail.has_defects is False


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_control_characters_stay_literal_in_address_and_decoded_in_subject(
    factory,
):
    """The structural parser gets no control character; Subject shows it."""
    mail = _parse(
        _message(f"{CONTROL} <sender@example.com>", CONTROL), factory
    )
    assert mail.from_ == [(CONTROL, "sender@example.com")]
    assert mail.subject == "\x00" * 4
    assert isinstance(mail.subject_json, str)
    assert json.loads(mail.subject_json) == "\x00" * 4
    assert mail.address_header_defects == [
        _address("control-characters-in-encoded-word", CONTROL)
    ]
    assert mail.header_decoding_defects == [
        _decoding("control-characters-in-encoded-word", CONTROL)
    ]


def test_tab_in_encoded_word_is_allowed():
    """TAB is no control character for this check."""
    mail = _parse(_message("=?utf-8?q?a=09b?= <a@example.com>", "x"), "string")
    assert mail.from_ == [("a\tb", "a@example.com")]
    assert mail.address_header_defects == []


def test_structure_drawing_escapes_decoded_nul():
    """The drawing shows a decoded NUL as an escape, never raw."""
    drawing = render_structure(
        _parse(_message("a@example.com", f"x {CONTROL}"), "string")
    )
    assert "\x00" not in drawing
    assert "\\x00" in drawing or "\\u0000" in drawing


def test_malformed_member_leaves_neighbours_intact():
    """A spaced word in one member changes nothing about the others."""
    mail = _parse(
        _message(
            f"ok@example.com, {SPACED} <x@example.com>, "
            '"Two" <two@example.com>'
        ),
        "string",
    )
    assert mail.from_ == [
        ("", "ok@example.com"),
        (SPACED, "x@example.com"),
        ("Two", "two@example.com"),
    ]
    assert [d["reason"] for d in mail.address_header_defects] == [
        "invalid-encoded-word"
    ]
    assert mail.address_header_defects[0]["raw"] == (
        f" {SPACED} <x@example.com>"
    )


def test_repeated_flaws_give_one_diagnostic_per_reason():
    """A value made of many flawed words does not multiply evidence."""
    subject = " ".join([GLUED, SPACED] * 50)
    mail = _parse(_message("a@example.com", subject), "string")
    assert [d["reason"] for d in mail.header_decoding_defects] == [
        "undelimited-encoded-word",
        "invalid-encoded-word",
    ]


def test_flaw_does_not_hide_a_decoding_failure():
    """A value that fails to decode stays literal and keeps both facts."""
    subject = f"{GLUED} =?no-such-codec?q?x?="
    mail = _parse(_message("a@example.com", subject), "string")
    assert mail.subject == subject
    assert [d["reason"] for d in mail.header_decoding_defects] == [
        "invalid-encoded-word",
        "undelimited-encoded-word",
    ]


_UNITS = ["=?a?b?", " =?utf-8?b?QU JD?=", "x=?a?q?b?=y"]


def _raw(unit, size):
    """A message whose From and Subject are ``size`` chars of ``unit``."""
    value = unit * (size // len(unit))
    return f"From: {value} <a@example.com>\r\nSubject: {value}\r\n\r\n"


def _elapsed(unit, size):
    """Time the parse of a From and a Subject made of ``unit`` repeats."""
    raw = _raw(unit, size)
    start = time.perf_counter()
    mail = mailparser.parse_from_string(raw)
    assert mail.from_
    return time.perf_counter() - start


@pytest.mark.parametrize("unit", _UNITS)
def test_detection_is_linear(unit):
    """Doubling the input costs about twice, never four times, the work.

    The two sizes take long enough for the ratio to stand above timer
    noise: a quadratic scan would make the second parse four times the
    first. Only the ratio is checked: the time one size takes depends
    on the interpreter and on the coverage tracer, which multiplies the
    cost of a per-character scan about five times in CI. The constant
    is bounded by ``test_detection_work_is_bounded``.
    """
    _elapsed(unit, 10_000)
    half = _elapsed(unit, 500_000)
    full = _elapsed(unit, 1_000_000)
    assert full < 3 * half


@pytest.mark.parametrize("unit", _UNITS)
def test_detection_work_is_bounded(unit):
    """Both paths visit each character a bounded number of times.

    The count does not depend on the interpreter or on the coverage
    tracer, so it also catches a scan that stays linear but costs many
    times more than the one measured. The units cost at most 1.5 visits
    per character; the bound of 4 is the smallest power of two with a
    margin of two, and a value of glued words (``x=?a?q?b?=y``) that
    worked out every span, not only the first, cost 4.36.
    """
    raw = _raw(unit, 20_000)
    names = ("_encoded_word_flaws", "_header_text_chunks")
    with bounded_address_work(len(raw)):
        with bounded_text_work(utils, names, len(raw), factor=4):
            mail = mailparser.parse_from_string(raw)
    assert mail.from_
    assert not mail.parser_error_defects


def _attachment(filename):
    """Build a message whose attachment carries ``filename``."""
    return (
        f"From: a@example.com\r\n{HEADERS}"
        "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n"
        "Content-Type: application/octet-stream\r\n"
        f'Content-Disposition: attachment; filename="{filename}"\r\n'
        "Content-Transfer-Encoding: base64\r\n\r\nYQ==\r\n--B--\r\n"
    )


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize(
    ("filename", "detail"),
    [
        (
            "invoice=?utf-8?q?.exe?=",
            "undelimited-encoded-word; raw='invoice=?utf-8?q?.exe?='",
        ),
        (
            "=?no-such-codec?q?x?=",
            "invalid-encoded-word: LookupError; raw='=?no-such-codec?q?x?='",
        ),
    ],
)
def test_filename_flaw_is_reported_as_text(factory, filename, detail):
    """The part defect is the sentence, never the repr of its record."""
    mail = _parse(_attachment(filename), factory)

    assert [
        text
        for defect in mail.defects
        for text in defect.get("mime-headers", [])
    ] == [f"MimeHeaderDefect: part 1, {detail}"]
    assert "HeaderDiagnostic" not in json.dumps(mail.defects)
