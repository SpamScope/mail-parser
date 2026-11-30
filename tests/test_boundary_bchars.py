"""A multipart boundary outside RFC 2046 section 5.1.1 is a defect.

The grammar allows 1 to 70 ``bchars`` and no trailing space.  The email
package splits a multipart on a boundary outside it differently for
text (the parts are found) and for bytes (they are not: the boundary is
compared as replacement characters, and the attachment stays in the
payload of the root).  Neither reported the boundary, so the str entry
point showed a clean message.  Both report it now, on the part that
declares it; what each entry point splits is unchanged.
"""

import os
import string

import pytest

import mailparser
from mailparser import utils

_FIXTURE = os.path.join(os.path.dirname(__file__), "mails", "mail_malformed_7")
_HEADERS = (
    "From: sender@example.com\r\nTo: victim@example.com\r\n"
    "Subject: boundary\r\nDate: Mon, 30 Nov 2026 19:00:00 +0100\r\n"
    "Message-ID: <bchars@example.com>\r\nMIME-Version: 1.0\r\n"
)
_BCHARS = string.digits + string.ascii_letters + "'()+_,-./:=? "
_OUTSIDE = "characters outside RFC 2046 bchars"
_TOO_LONG = "longer than 70 characters"
_TRAILING = "trailing space"
_FACTORIES = pytest.mark.parametrize("factory", ["bytes", "string"])


def _message(mail):
    """The parsed message; Pyright sees ``mail.message`` as Optional."""
    assert mail.message is not None
    return mail.message


def _parse(raw, factory):
    """Parse ``raw`` through the bytes or the str entry point."""
    if factory == "bytes":
        return mailparser.parse_from_bytes(
            raw.encode("utf-8", "surrogateescape")
        )
    return mailparser.parse_from_string(raw)


def _quoted(value):
    """Quote ``value`` as a parameter of a Content-Type header."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _multipart(boundary, subtype="mixed", declared=None):
    """A multipart message whose delimiters are the boundary given."""
    declared = declared or f"boundary={_quoted(boundary)}"
    return (
        _HEADERS
        + f"Content-Type: multipart/{subtype}; {declared}\r\n\r\n"
        + f"--{boundary}\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        + f"--{boundary}--\r\n"
    )


def _defect(boundary, *reasons, part=0):
    """The text of the one defect of a boundary, naming each rule broken."""
    return (
        f"MimeHeaderDefect: part {part}, invalid-boundary-parameter: "
        f"{', '.join(reasons)}; raw={boundary!r}"
    )


def _mime_defects(mail):
    """Every MIME header defect, in the order they were recorded."""
    return [
        detail
        for defect in mail.defects
        for detail in defect.get("mime-headers", [])
    ]


def _grammar_defects(mail):
    """The MIME header defects that are no escaped form of a value."""
    return [
        detail for detail in _mime_defects(mail) if "decoded=" not in detail
    ]


def test_fixture_is_reported_by_the_bytes_entry_point():
    """The bytes path keeps hiding the attachment but names the cause."""
    mail = mailparser.parse_from_file(_FIXTURE)

    assert mail.has_defects is True
    assert mail.defects_categories == {
        "StartBoundaryNotFoundDefect",
        "MultipartInvariantViolationDefect",
        "MimeHeaderDefect",
    }
    assert mail.attachments == []
    assert _mime_defects(mail) == [_defect("Bé", _OUTSIDE)]


def test_fixture_is_reported_by_the_str_entry_point():
    """The str path keeps splitting the multipart and is no longer clean."""
    with open(_FIXTURE, encoding="utf-8", newline="") as handle:
        mail = mailparser.parse_from_string(handle.read())

    assert mail.has_defects is True
    assert mail.defects_categories == {"MimeHeaderDefect"}
    assert [item["filename"] for item in mail.attachments] == ["hidden.bin"]
    assert _mime_defects(mail) == [_defect("Bé", _OUTSIDE)]


@_FACTORIES
@pytest.mark.parametrize(
    ("boundary", "reasons"),
    [
        pytest.param("Bé", [_OUTSIDE], id="non-ASCII"),
        pytest.param("a\x01b", [_OUTSIDE], id="control character"),
        pytest.param("a\tb", [_OUTSIDE], id="tab"),
        pytest.param("a\x7fb", [_OUTSIDE], id="delete"),
        *(
            pytest.param(f"a{char}b", [_OUTSIDE], id=f"punctuation {char}")
            for char in '";<>@[]\\!#$%&*{|}~^`'
        ),
        pytest.param("a" * 71, [_TOO_LONG], id="71 characters"),
        pytest.param("a" * 200, [_TOO_LONG], id="200 characters"),
        pytest.param("ab ", [_TRAILING], id="trailing space"),
        pytest.param("a" * 70 + " ", [_TRAILING], id="70 and a space"),
        pytest.param("é" * 71, [_OUTSIDE, _TOO_LONG], id="two violations"),
        pytest.param(
            "é" * 71 + " ",
            [_OUTSIDE, _TOO_LONG, _TRAILING],
            id="three violations",
        ),
        pytest.param(
            "é" * 70 + " ",
            [_OUTSIDE, _TRAILING],
            id="outside and trailing space",
        ),
    ],
)
def test_each_violation_is_a_defect_of_the_root(boundary, reasons, factory):
    """One defect names every violated rule, with the value as raw once."""
    mail = _parse(_multipart(boundary), factory)

    assert mail.has_defects is True
    assert "MimeHeaderDefect" in mail.defects_categories
    assert _grammar_defects(mail) == [_defect(boundary, *reasons)]
    assert "MimeHeaderDefect" in mail.mime_tree[0]["defects"]
    for text in (
        mail.mail_json,
        mail.mime_tree_json,
        mailparser.render_structure(mail),
    ):
        text.encode("utf-8")


@_FACTORIES
def test_invalid_octets_keep_their_evidence(factory):
    """The view shows a replacement character; the octets stay quoted."""
    mail = _parse(_multipart("a\udcffb"), factory)

    assert _mime_defects(mail) == [
        "MimeHeaderDefect: part 0, content-type[0]: invalid UTF-8; "
        "raw='multipart/mixed; boundary=\"a\\\\xffb\"'",
        _defect("a\ufffdb", _OUTSIDE),
    ]
    mail.mail_json.encode("utf-8")


@_FACTORIES
def test_surrogates_of_a_decoded_value_are_shown_escaped(factory):
    """A codec that yields lone surrogates cannot break the encoding."""
    mail = _parse(
        _multipart(
            "b", declared="boundary*=unicode_escape''B%5Cudcc3%5Cudca9"
        ),
        factory,
    )

    escaped = "B\\udcc3\\udca9"
    assert _mime_defects(mail) == [
        _defect("B\udcc3\udca9", _OUTSIDE),
        "MimeHeaderDefect: part 0, invalid-boundary-parameter: "
        f"decoded={escaped!r}",
    ]
    mail.mail_json.encode("utf-8")
    mailparser.render_structure(mail).encode("utf-8")


@_FACTORIES
@pytest.mark.parametrize(
    "boundary",
    [
        pytest.param(_BCHARS[:62], id="digits and letters"),
        pytest.param(_BCHARS[62:].strip(), id="every punctuation bchar"),
        pytest.param("a b c", id="inner spaces"),
        pytest.param(" a", id="leading space"),
        pytest.param("a" * 70, id="70 characters"),
        pytest.param("a", id="one character"),
    ],
)
def test_conforming_boundary_records_nothing(boundary, factory):
    """A boundary made of every allowed bchar is no defect."""
    mail = _parse(_multipart(boundary), factory)

    assert mail.has_defects is False
    assert mail.defects == []
    assert mail.mime_tree[0]["boundary"] == boundary


@_FACTORIES
def test_rfc2231_encoded_boundary_is_reported_once(factory):
    """The decoded value is checked, and only once."""
    mail = _parse(
        _multipart("Bé", declared="boundary*=utf-8''B%C3%A9"), factory
    )

    assert _mime_defects(mail) == [_defect("Bé", _OUTSIDE)]


@_FACTORIES
def test_rfc2231_encoded_conforming_boundary_records_nothing(factory):
    """An encoded boundary that decodes to bchars conforms."""
    mail = _parse(
        _multipart("a b", declared="boundary*=utf-8''a%20b"), factory
    )

    assert mail.has_defects is False


@_FACTORIES
def test_rfc2231_trailing_space_is_reported(factory):
    """The trailing space of an encoded value is seen before it is cut."""
    mail = _parse(_multipart("ab", declared="boundary*=utf-8''ab%20"), factory)

    assert _mime_defects(mail) == [_defect("ab ", _TRAILING)]


@_FACTORIES
def test_rfc2231_undecodable_boundary_keeps_its_own_defect(factory):
    """A charset that refuses the octets is reported as before."""
    mail = _parse(
        _multipart("b", declared="boundary*=undefined''b%C3%A9"), factory
    )

    assert _mime_defects(mail) == [
        "MimeHeaderDefect: part 0, invalid-boundary-parameter: "
        "raw=('undefined', '', 'b\u00c3\u00a9')",
        _defect("b\u00c3\u00a9", _OUTSIDE),
    ]
    mail.mail_json.encode("utf-8")


@_FACTORIES
def test_non_multipart_boundary_is_not_reported(factory):
    """Only ``multipart/*`` parts are checked."""
    mail = _parse(
        _HEADERS + 'Content-Type: text/plain; boundary="Bé"\r\n\r\nhi\r\n',
        factory,
    )

    assert mail.has_defects is False


@_FACTORIES
def test_inner_part_defect_is_attributed_to_that_part(factory):
    """The root is intact: the defect is on the inner multipart."""
    raw = (
        _HEADERS
        + "Content-Type: multipart/mixed; boundary=outer\r\n\r\n"
        + "--outer\r\nContent-Type: text/plain\r\n\r\nfirst\r\n"
        + '--outer\r\nContent-Type: multipart/alternative; boundary="Bé"\r\n'
        + "\r\n--Bé\r\nContent-Type: text/plain\r\n\r\ninner\r\n--Bé--\r\n"
        + "--outer--\r\n"
    )
    mail = _parse(raw, factory)

    assert mail.has_defects is True
    assert mail.mime_tree[0]["defects"] == []
    assert mail.mime_tree[1]["defects"] == []
    assert "MimeHeaderDefect" in mail.mime_tree[2]["defects"]
    assert _mime_defects(mail) == [_defect("Bé", _OUTSIDE, part=2)]


@_FACTORIES
def test_multipart_signed_is_checked(factory):
    """The subtype does not matter."""
    mail = _parse(_multipart("Bé", subtype="signed"), factory)

    assert _mime_defects(mail) == [_defect("Bé", _OUTSIDE)]


@_FACTORIES
def test_structure_drawing_shows_the_warning_mark(factory):
    """The part is marked because the defect is recorded, not guessed."""
    mail = _parse(_multipart("Bé"), factory)
    clean = _parse(_multipart("B"), factory)

    assert "⚠ MimeHeaderDefect" in mailparser.render_structure(mail)
    assert "⚠" not in mailparser.render_structure(clean)


def test_reading_the_tree_does_not_change_the_message():
    """The check reads parameters only: the header stays as sent."""
    mail = mailparser.parse_from_string(_multipart("Bé"))
    before = str(_message(mail)["Content-Type"])

    assert mail.mime_tree[0]["boundary"] == "Bé"
    assert str(_message(mail)["Content-Type"]) == before


def test_check_is_one_pass_over_the_boundary():
    """A boundary of a million characters is checked, not expanded."""
    view = utils.RecoveringMessage()
    view["Content-Type"] = "multipart/mixed; boundary=" + "é" * 10**6
    defects = []

    utils.mime_boundary(view, defects=defects)

    assert [text.split(";")[0] for text in defects] == [
        "invalid-boundary-parameter: characters outside RFC 2046 bchars, "
        "longer than 70 characters"
    ]


@_FACTORIES
def test_declared_value_is_quoted_once_for_every_rule(factory):
    """Three broken rules are one defect: the output does not triple."""
    big = "é" * 10**6 + " "
    mail = _parse(
        _multipart("b", declared=f"boundary={_quoted(big)}"), factory
    )

    assert [
        detail
        for detail in _grammar_defects(mail)
        if "invalid-boundary-parameter" in detail
    ] == [_defect(big, _OUTSIDE, _TOO_LONG, _TRAILING)]
    # The header once, the defect once, a little structure: not 4 MB.
    assert len(mail.mail_json) < 2 * len(big) + 10**4
