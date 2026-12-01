"""The flattening passes write a header as it is stored.

``Compat32`` builds an ``Header`` of the value and encodes
it.  Without a line length limit, which is how the parser flattens an
attached container and ``message_as_string``, that cost grows with the
square of the length of the value, and a non-ASCII value comes out as
encoded words the sender did not send.  ``RecoveringPolicy`` writes the
value as the feed parser stored it: RFC 5322 section 2.2.3 makes a line
break followed by white space a fold, and RFC 2047 section 5 says
encoded words are generated only where a header is written from text,
which a header read from a message is not.  ``str.splitlines()`` also
breaks at a form feed and at U+2028, where the feed parser does not.
"""

import email
import email.errors
import email.policy
import time
from email.header import Header
from email.policy import Compat32
from typing import Any

import pytest

import mailparser
from mailparser.utils import RECOVERING_POLICY, RecoveringPolicy

_HEADER_ERRORS = (
    email.errors.HeaderParseError,
    getattr(email.errors, "HeaderWriteError", email.errors.HeaderParseError),
)
_UNLIMITED = pytest.mark.parametrize("limit", [0, None])


def _fold(value, **policy):
    return RecoveringPolicy(**policy).fold("X-A", value)


@_UNLIMITED
@pytest.mark.parametrize(
    "value",
    [
        "plain",
        "",
        "a b  c\td",
        "trailing ",
        "trailing  ",
        "trailing\t ",
        "first\r\n second\r\n\tthird",
        "first \r\n second \r\n third ",
        "first\n second\r third",
        "first\r\n \r\n second",
        "first\r\n \t\r\n second",
        "first\r\n  \r\n second",
        "=?utf-8?q?caf=C3=A9?= \r\n =?utf-8?q?x?=",
        "a\x00b\x7fc",
    ],
)
def test_ascii_value_is_written_as_compat32_writes_it(value, limit):
    """Without a limit an ASCII header is what ``Compat32`` makes of it."""
    assert _fold(value, max_line_length=limit) == Compat32(
        max_line_length=limit
    ).fold("X-A", value)


@pytest.mark.parametrize("value", ["word " * 40, "a" * 100, "a;b, c " * 20])
def test_ascii_value_is_folded_under_a_limit(value):
    """With a limit the folding is the one of ``Compat32``."""
    folded = _fold(value, max_line_length=78)

    assert folded == Compat32(max_line_length=78).fold("X-A", value)
    assert folded.count("\n") > 1 or " " not in value


@pytest.mark.parametrize(
    ("value", "written"),
    [
        ("é", "X-A: é\n"),
        ("é \r\n  é ", "X-A: é \n  é \n"),
        ("é\r\n\tb\r c", "X-A: é\n\tb\n c\n"),
        ("a\x0cb", "X-A: a\x0cb\n"),
        ("a\x0b\x1c\x1d\x1e b", "X-A: a\x0b\x1c\x1d\x1e b\n"),
        ("é   \x85", "X-A: é   \x85\n"),
        ("a\x0cB: c", "X-A: a\x0cB: c\n"),
        ("\udce9\udcff", "X-A: \udce9\udcff\n"),
    ],
)
def test_value_is_written_as_it_is_stored(value, written):
    """No encoded word, and a break only where the feed parser has one."""
    assert _fold(value) == written
    assert _fold(value, max_line_length=78) == written


def test_non_ascii_continuation_lines_use_the_line_separator():
    """CRLF, CR and LF are one break; the policy chooses what is written."""
    value = "é\r\n b\r c\n d"

    assert _fold(value, linesep="\r\n") == "X-A: é\r\n b\r\n c\r\n d\r\n"


@pytest.mark.parametrize("limit", [0, 78])
@pytest.mark.parametrize(
    ("value", "written"),
    [
        ("a\nB: c", "X-A: a\n B: c\n"),
        ("é\nB: c", "X-A: é\n B: c\n"),
        ("é\r\nB: c", "X-A: é\n B: c\n"),
        ("a\n--B", "X-A: a\n --B\n"),
        ("é\n\nB: c", "X-A: é\n \n B: c\n"),
        ("a\x0c\nb", "X-A: a\x0c\n b\n"),
    ],
)
def test_line_break_without_white_space_continues_the_value(
    value, written, limit
):
    """
    The parser cannot store one, a caller-built message can: no line of
    the output is another header, a blank line or a boundary line.
    """
    folded = _fold(value, max_line_length=limit)

    assert all(line[:1] in (" ", "\t") for line in folded.split("\n")[1:-1]), (
        folded
    )
    if limit == 0:
        assert folded == written


def test_header_object_is_folded_as_before():
    """A ``Header`` is no stored text: ``Compat32`` writes it."""
    header: Any = Header("é", "utf-8")

    assert _fold(header) == Compat32().fold("X-A", header)


def test_fold_binary_writes_the_octets_of_the_message():
    """The octets of a message from bytes, the UTF-8 of one from a str."""
    policy = RECOVERING_POLICY.clone(max_line_length=0)

    assert policy.fold_binary("X-A", "caf\udcc3\udca9 \udce9") == (
        b"X-A: caf\xc3\xa9 \xe9\n"
    )
    assert policy.fold_binary("X-A", "café ü") == "X-A: café ü\n".encode()
    assert policy.fold_binary("X-A", "plain") == b"X-A: plain\n"
    header: Any = Header("é", "utf-8")
    assert policy.fold_binary("X-A", header) == Compat32().fold_binary(
        "X-A", header
    )


@pytest.mark.parametrize("value", ["\ud800", "é\udfff"])
def test_fold_binary_refuses_a_surrogate_that_is_no_octet(value):
    """Only a str holds one; the bytes pass is refused as before."""
    with pytest.raises(UnicodeEncodeError):
        RECOVERING_POLICY.fold_binary("X-A", value)


@pytest.mark.parametrize("parse", ["bytes", "string"])
def test_ascii_message_is_written_as_the_stdlib_writes_it(parse):
    """``message_as_string`` of an ASCII message is ``as_string()``."""
    raw = (
        b"From: a@b.example\r\n"
        b"To: x@y.example,\r\n z@y.example\r\n"
        b"Subject: a folded \r\n subject  with spaces \r\n\tand a tab\r\n"
        b"X-Long: " + b"word " * 30 + b"\r\n"
        b'Content-Type: multipart/mixed;\r\n boundary="B"\r\n\r\n'
        b"--B\r\nContent-Type: text/plain\r\n\r\nbody\r\n--B--\r\n"
    )
    mail = (
        mailparser.parse_from_bytes(raw)
        if parse == "bytes"
        else mailparser.parse_from_string(raw.decode("ascii"))
    )

    assert mail.message_as_string == email.message_from_bytes(raw).as_string()


def test_non_ascii_header_is_written_as_the_sender_wrote_it():
    """No ``=?utf-8?q?`` and no ``=?unknown-8bit?q?``."""
    raw = "From: a@b.example\r\nSubject: café\r\n\r\nbody\r\n"
    from_bytes = mailparser.parse_from_bytes(raw.encode("utf-8"))
    from_string = mailparser.parse_from_string(raw)

    assert from_string.message_as_string == (
        "From: a@b.example\nSubject: café\n\nbody\n"
    )
    assert from_bytes.message_as_string.encode("utf-8", "surrogateescape") == (
        "From: a@b.example\nSubject: café\n\nbody\n"
    ).encode("utf-8")


def test_form_feed_header_is_one_line():
    """Written as stored, the form feed is no break and nothing forges."""
    raw = (
        b"From: a@b.example\r\nX-A: a\x0c--B\x0cforged\r\n"
        b"Subject: kept\r\n\r\nbody\r\n"
    )
    mail = mailparser.parse_from_bytes(raw)

    assert mail.message_as_string == (
        "From: a@b.example\nX-A: a\x0c--B\x0cforged\nSubject: kept\n\nbody\n"
    )


def _attached(subject):
    return (
        b"From: a@b.c\r\nContent-Type: multipart/mixed; boundary=O\r\n\r\n"
        b"--O\r\nContent-Type: message/rfc822\r\n"
        b"Content-Disposition: attachment; filename=f.eml\r\n\r\n"
        b"Subject: " + subject + b"\r\n\r\nbody\r\n--O--\r\n"
    )


def _best_of_three(function):
    times = []
    for _ in range(3):
        start = time.perf_counter()
        function()
        times.append(time.perf_counter() - start)
    return min(times)


@pytest.mark.parametrize(
    "unit",
    [
        pytest.param("é".encode(), id="utf-8"),
        pytest.param(b"\xe9", id="8-bit"),
        pytest.param(b"ab ", id="ascii words"),
    ],
)
def test_parse_time_is_linear_in_the_length_of_an_attached_header(unit):
    """
    Regression: flattening an attached container without a line limit
    re-joined the current line for every character, and
    ``email.header`` for every word: 80 KB took twelve seconds.
    """
    small = _attached(unit * (40_000 // len(unit)))
    large = _attached(unit * (80_000 // len(unit)))

    t_small = _best_of_three(lambda: mailparser.parse_from_bytes(small))
    t_large = _best_of_three(lambda: mailparser.parse_from_bytes(large))

    mail = mailparser.parse_from_bytes(large)
    assert [item["filename"] for item in mail.attachments] == ["f.eml"]
    assert mail.resource_limit_defects == []
    assert t_large < 1
    assert t_large < 3 * t_small + 0.05


@pytest.mark.parametrize(
    "unit",
    [
        pytest.param("é".encode(), id="utf-8"),
        pytest.param(b"ab ", id="ascii words"),
    ],
)
def test_message_as_string_is_linear_in_the_length_of_a_header(unit):
    """The top-level header has the same cost, and so has the export."""
    raw = b"From: a@b.c\r\nSubject: " + unit * (80_000 // len(unit))
    mail = mailparser.parse_from_bytes(raw + b"\r\n\r\nbody\r\n")

    assert _best_of_three(lambda: mail.message_as_string) < 1


@pytest.mark.parametrize("octet", [b"\xe9", b"a"])
def test_message_as_string_is_linear_in_the_length_of_a_boundary(octet):
    """A long non-ASCII boundary is written in a header and as delimiters."""
    boundary = octet * 80_000
    raw = (
        b'From: a@b.c\r\nContent-Type: multipart/mixed; boundary="'
        + boundary
        + b'"\r\n\r\n--'
        + boundary
        + b"\r\nContent-Type: text/plain\r\n\r\nx\r\n--"
        + boundary
        + b"--\r\n"
    )
    mail = mailparser.parse_from_bytes(raw)

    assert _best_of_three(lambda: mail.message_as_string) < 1
