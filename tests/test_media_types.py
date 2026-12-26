"""MIME media types preserve their declarations and interpret comments."""

import base64
import email

import pytest
from parse_routes import PARSE_ROUTES, parse_route
from work_budget import bounded_text_work

import mailparser
from mailparser import utils

_HEADERS = (
    "Date: Thu, 01 Oct 2026 12:00:00 +0000\r\n"
    "From: sender@sender.example\r\n"
    "MIME-Version: 1.0\r\n"
)
_MIXED = "multipart/mixed; boundary=B"
_FILE = (
    "--B\r\nContent-Type: text/plain\r\n\r\nplain\r\n"
    "--B\r\nContent-Type: text/plain\r\n"
    "Content-Disposition: attachment; filename=sample.txt\r\n"
    "Content-Transfer-Encoding: base64\r\n\r\nT0s=\r\n--B--\r\n"
)
_HTML = "<p>Example</p>"
_ROUTES = pytest.mark.parametrize("route", PARSE_ROUTES)


def _message(value, payload):
    return _HEADERS + f"Content-Type: {value}\r\n\r\n{payload}"


def _siblings(value):
    return (
        f"--B\r\nContent-Type: {value}\r\n\r\n{_HTML}\r\n"
        "--B\r\nContent-Type: text/plain\r\n\r\nplain\r\n--B--\r\n"
    )


def _same_structure(mail, control, index, value):
    assert not control.has_defects
    assert not mail.has_defects
    assert mail.defects == control.defects == []
    assert mail.attachments == control.attachments
    assert mail.body == control.body
    assert mail.text_plain == control.text_plain
    assert mail.text_html == control.text_html
    assert mail.text_not_managed == control.text_not_managed
    expected = [entry.copy() for entry in control.mime_tree]
    assert expected[index]["content_type_raw"] != value
    expected[index]["content_type_raw"] = value
    assert mail.mime_tree == expected
    assert mail.message is not None
    part = list(mail.message.walk())[index]
    assert part.get_content_type() == expected[index]["content_type"]
    assert dict(part.raw_items())["Content-Type"] == value
    assert mail.mime_tree == expected


@_ROUTES
def test_commented_mixed_with_attachment(route, tmp_path):
    """The feed parser must see the container before reading its body."""
    value = "(c) multipart/mixed; boundary=B"
    path = tmp_path / "source.eml"
    control = parse_route(_message(_MIXED, _FILE), route, path)
    mail = parse_route(_message(value, _FILE), route, path)
    assert len(mail.attachments) == 1
    assert base64.b64decode(mail.attachments[0]["payload"]) == b"OK"
    mail.write_attachments(tmp_path)
    assert (tmp_path / "sample.txt").read_bytes() == b"OK"
    assert mail.text_plain == ["plain"]
    assert [
        (e["parent"], e["roles"], e["attachment"]) for e in mail.mime_tree
    ] == [
        (None, ["container"], None),
        (0, ["body"], None),
        (0, ["attachment"], 0),
    ]
    _same_structure(mail, control, 0, value)
    mail.parse()
    _same_structure(mail, control, 0, value)


@_ROUTES
def test_commented_html_leaf(route, tmp_path):
    """The HTML body occurs once even if the old joined body showed it."""
    value = "text/html (c)"
    path = tmp_path / "source.eml"
    control = parse_route(
        _message(_MIXED, _siblings("text/html")), route, path
    )
    mail = parse_route(_message(_MIXED, _siblings(value)), route, path)
    assert mail.text_html == [_HTML]
    assert mail.text_plain == ["plain"]
    assert mail.body.count(_HTML) == 1
    assert mail.text_not_managed == []
    _same_structure(mail, control, 1, value)


@_ROUTES
@pytest.mark.parametrize(
    "value, expected, payload",
    [
        ("text/plain (note)", "text/plain", "plain"),
        (
            "multipart/alternative (note); boundary=B",
            "multipart/alternative; boundary=B",
            _siblings("text/html"),
        ),
        (
            "(note) multipart/alternative; boundary=B",
            "multipart/alternative; boundary=B",
            _siblings("text/html"),
        ),
    ],
)
def test_media_type_controls(value, expected, payload, route, tmp_path):
    """Commented text and alternatives have the ordinary part roles."""
    path = tmp_path / "source.eml"
    control = parse_route(_message(expected, payload), route, path)
    mail = parse_route(_message(value, payload), route, path)
    _same_structure(mail, control, 0, value)


@pytest.mark.parametrize(
    "value",
    [
        r'(outer (inner\) note))Multipart(x)/(y)Mixed(z); boundary="B"',
        'multipart\r\n (note) /\r\n\tmixed; (x) boundary (y)= (z)"B"(w)',
        'multipart/mixed (a; boundary=X; "quoted); boundary=B',
        "multipart \r\n \r\n\t/ (old\\\x00pair) mixed; boundary=B",
        "multipart/mixed; boundary*0* (note)=utf-8''%42",
    ],
)
def test_comments_in_structured_field(value, tmp_path):
    """Treat nested comments as separators even next to parameters."""
    control = mailparser.parse_from_bytes(_message(_MIXED, _FILE).encode())
    mail = mailparser.parse_from_bytes(_message(value, _FILE).encode())
    _same_structure(mail, control, 0, value)
    assert mail.mime_tree[0]["boundary"] == "B"


def test_nested_comments_and_literal_parentheses():
    """Quoted parameters and RFC 2231 segments keep their own text."""
    inner = '(a) multipart/mixed; boundary="B(c)"'
    leaf = (
        "text (b)/ html; charset=(note)utf-8;\r\n"
        " name*0*=utf-8''caf%C3%A9; name*1 (x)=\"(1).html\""
    )
    raw = _message(
        _MIXED,
        f"--B\r\nContent-Type: {inner}\r\n\r\n"
        f"--B(c)\r\nContent-Type: {leaf}\r\n"
        "Content-Disposition: inline\r\n"
        "Content-Transfer-Encoding: base64 (note)\r\n\r\n"
        "Y2Fmw6k=\r\n--B(c)--\r\n--B--\r\n",
    )
    mail = mailparser.parse_from_bytes(raw.encode())
    assert mail.text_html == ["café"]
    assert mail.attachments[0]["filename"] == "café(1).html"
    assert mail.attachments[0]["mail_content_type"] == "text/html"
    assert base64.b64decode(mail.attachments[0]["payload"]) == "café".encode()
    assert mail.mime_tree[1]["boundary"] == "B(c)"
    assert mail.mime_tree[2]["content_type_raw"] == leaf
    assert mail.mime_tree[2]["roles"] == ["attachment", "body"]
    assert not mail.has_defects


def test_commented_digest_child_default():
    """A missing field keeps the default set by the enclosing digest."""
    value = "(a) multipart/digest (b); boundary=B"
    payload = "--B\r\n\r\n" + _HEADERS + "\r\nhello\r\n--B--\r\n"
    mail = mailparser.parse_from_string(_message(value, payload))
    assert [entry["content_type"] for entry in mail.mime_tree] == [
        "multipart/digest",
        "message/rfc822",
        "text/plain",
    ]
    assert mail.mime_tree[1]["content_type_raw"] is None
    assert mail.text_plain == ["hello"]
    assert not mail.has_defects


@pytest.mark.parametrize(
    "value, reason, html",
    [
        ("text/html (unfinished", "unclosed comment", True),
        ("text/html (bad\x00comment)", "NUL in comment", True),
        ("(unfinished text/html", "unclosed comment", False),
        ("te(c)xt/html", "invalid type", False),
        ("text/ht(c)ml", "invalid subtype", False),
        ("text/html text/plain", "invalid subtype", False),
        ("(text/html)", "missing type", False),
        ("text", "missing subtype", False),
    ],
)
def test_invalid_type_preserves_text_and_neighbour(value, reason, html):
    """A complete prefix survives, while separate tokens never join."""
    mail = mailparser.parse_from_string(_message(_MIXED, _siblings(value)))
    assert mail.text_html == ([_HTML] if html else [])
    assert mail.text_plain == (["plain"] if html else [_HTML, "plain"])
    assert mail.body.count(_HTML) == 1
    assert mail.mime_tree[1]["content_type_raw"] == value
    assert mail.has_defects
    assert mail.defects_categories == {"MimeHeaderDefect"}
    assert mail.defects == [
        {
            "mime-headers": [
                "MimeHeaderDefect: part 1, content-type[0]: "
                f"invalid-media-type: {reason}; raw={value!r}"
            ]
        }
    ]
    assert mail.mime_tree[1]["defects"] == ["MimeHeaderDefect"]
    assert mail.mime_tree[2]["defects"] == []


def test_repeated_types():
    """Only the first declaration is selected. Keep every occurrence."""
    values = ["text/html (first)", "text/plain", "text/ht(c)ml"]
    raw = _message("\r\nContent-Type: ".join(values), _HTML)
    mail = mailparser.parse_from_string(raw)
    assert mail.text_html == [_HTML]
    assert mail.message is not None
    assert mail.message.get_all("Content-Type") == values
    assert mail.defects[0]["mime-headers"] == [
        "MimeHeaderDefect: part 0, content-type[1]: "
        "duplicate-content-type; raw='text/plain'",
        "MimeHeaderDefect: part 0, content-type[2]: "
        "duplicate-content-type, invalid-media-type: invalid subtype; "
        "raw='text/ht(c)ml'",
    ]


def test_caller_tree_preserved():
    """Read caller-owned subparts without changing their policy or values."""
    raw = _message(_MIXED, _siblings("text/html (c)"))
    part = email.message_from_string(raw)
    part.replace_header("Content-Type", "(c) " + _MIXED)
    parts = list(part.walk())
    before = [list(p.raw_items()) for p in parts]
    mail = mailparser.MailParser(part)
    assert mail.text_html == [_HTML]
    assert mail.mime_tree[0]["content_type"] == "multipart/mixed"
    assert not mail.has_defects
    assert mail.message is part
    assert list(part.walk()) == parts
    assert [list(p.raw_items()) for p in parts] == before


def test_caller_missing_structure():
    """Never infer a new tree from the opaque payload of a caller."""
    value = "(c) " + _MIXED
    part = email.message_from_string(_message(value, _FILE))
    assert not part.is_multipart()
    before = list(part.raw_items())
    mail = mailparser.MailParser(part)
    assert mail.has_defects
    assert mail.defects[0]["mime-headers"] == [
        "MimeHeaderDefect: part 0, content-type[0]: "
        f"incomplete-container; raw={value!r}"
    ]
    assert len(mail.mime_tree) == 1
    assert mail.body == _FILE
    assert mail.attachments == []
    assert list(part.raw_items()) == before
    assert part.get_payload() == _FILE
    assert part.defects == []


def test_split_boundary_is_not_invented():
    """A broken parameter cannot provide a boundary for construction."""
    value = "multipart/mixed; boundary=B(c)X; charset=us-ascii"
    mail = mailparser.parse_from_string(_message(value, _FILE))
    assert mail.mime_tree[0]["boundary"] is None
    assert mail.mime_tree[0]["charset"] == "us-ascii"
    assert mail.mime_tree[0]["content_type_raw"] == value
    assert mail.body == _FILE
    assert mail.attachments == []
    assert any(
        f"invalid-media-type: split parameter; raw={value!r}" in detail
        for defect in mail.defects
        for detail in defect.get("mime-headers", [])
    )


@pytest.mark.parametrize(
    "comments",
    [
        "(" * 2048 + "comment" + ")" * 2048,
        "(x)" * 2048,
    ],
    ids=["nested", "adjacent"],
)
def test_comments_have_linear_work(comments):
    """Instrument the live MIME scan across parsing and lazy reads."""
    value = f"{comments} text/html"
    with bounded_text_work(utils, ("_media_type",), len(value), factor=8):
        mail = mailparser.parse_from_string(_message(value, _HTML))
        assert mail.text_html == [_HTML]
        assert mail.mime_tree[0]["content_type_raw"] == value
        assert not mail.has_defects


def test_media_type_cache_follows_header_edits(monkeypatch):
    """Do not rescan one declaration or retain a stale interpretation."""
    calls = []
    scan = utils._media_type

    def counted(value):
        calls.append(value)
        return scan(value)

    monkeypatch.setattr(utils, "_media_type", counted)
    original = "text/html (c); charset=us-ascii"
    changed = "text/plain (new); charset=utf-8"
    mail = mailparser.parse_from_string(_message(original, _HTML))
    assert mail.mime_tree[0]["content_type"] == "text/html"
    assert mail.message is not None
    mail.message.replace_header("Content-Type", changed)
    assert mail.message.get_content_type() == "text/plain"
    assert mail.message.get_content_charset() == "utf-8"
    del mail.message["Content-Type"]
    assert mail.message.get_content_charset() is None
    assert calls == [original, changed]


def test_container_serialization_keeps_original_declarations(tmp_path):
    """An attached message is serialized with the field as stored."""
    value = "(a) message/rfc822"
    inner = _message("text/html (b)", _HTML)
    raw = (
        _HEADERS + f"Content-Type: {value}\r\n"
        "Content-Disposition: attachment; filename=sample.eml\r\n\r\n" + inner
    )
    mail = mailparser.parse_from_bytes(raw.encode())
    assert mail.mime_tree[0]["roles"] == ["container", "attachment"]
    assert mail.mime_tree[1]["content_type"] == "text/html"
    assert mail.mime_tree[1]["content_type_raw"] == "text/html (b)"
    assert not mail.has_defects
    mail.write_attachments(tmp_path)
    written = (tmp_path / "sample.eml").read_bytes()
    assert written == inner.replace("\r\n", "\n").encode()
    assert f"Content-Type: {value}" in mail.message_as_string


def test_boundary_octets_with_comments():
    """Interpret a continued delimiter using the bytes of its declaration."""
    value = "(a) multipart/mixed; boundary*0*=iso-8859-1''%E9; boundary*1=(b)X"
    raw = _message(value, "").encode() + _FILE.encode().replace(
        b"--B", b"--\xe9X"
    )
    mail = mailparser.parse_from_bytes(raw)
    assert mail.text_plain == ["plain"]
    assert base64.b64decode(mail.attachments[0]["payload"]) == b"OK"
    assert mail.mime_tree[0]["boundary"] == "éX"
    assert mail.mime_tree[0]["content_type_raw"] == value
    assert mail.defects_categories == {"MimeHeaderDefect"}
    (detail,) = mail.defects[0]["mime-headers"]
    assert "invalid-boundary-parameter" in detail
    assert "--\udce9X" in mail.message_as_string


def test_epilogue_uses_the_same_type_resolution():
    """A recovered leaf changes neither stored text nor recovery status."""
    extra = f"--B\r\nContent-Type: text/html (c)\r\n\r\n{_HTML}\r\n--B--\r\n"
    mail = mailparser.parse_from_string(_message(_MIXED, _FILE) + extra)
    assert mail.text_html == [_HTML]
    assert mail.message is not None
    assert mail.message.epilogue == extra
    assert mail.defects_categories == {"MimeEpilogueDefect"}
    assert mail.mime_tree[-1]["recovered"]
    assert mail.mime_tree[-1]["content_type_raw"] == "text/html (c)"


def test_escaped_quote_keeps_parentheses_literal():
    """The quoted filename may contain an escaped quote and semicolon."""
    value = r'text/plain (c); name="a\"(b);c.txt" (note)'
    raw = _message(value, "text")
    mail = mailparser.parse_from_string(raw)
    assert mail.attachments[0]["filename"] == 'a"(b);c.txt'
    assert mail.attachments[0]["mail_content_type"] == "text/plain"
    assert mail.mime_tree[0]["content_type_raw"] == value
    assert not mail.has_defects


def test_malformed_multipart_subtype_preserves_children():
    """A malformed subtype cannot erase an explicit multipart boundary."""
    value = "multipart/\ud800mixed; boundary=B"
    mail = mailparser.parse_from_string(_message(value, _FILE))
    assert mail.text_plain == ["plain"]
    assert base64.b64decode(mail.attachments[0]["payload"]) == b"OK"
    assert mail.mime_tree[0]["boundary"] == "B"
    assert mail.mime_tree[0]["defects"] == [
        "HeaderDecodeDefect",
        "MimeHeaderDefect",
    ]
    assert all(not e["defects"] for e in mail.mime_tree[1:])
    assert any(
        "invalid-media-type: invalid subtype" in detail
        for defect in mail.defects
        for detail in defect.get("mime-headers", [])
    )
    mail.mail_json.encode("utf-8")


def test_empty_subtype_and_parameter_comment_are_both_reported():
    """A second syntax problem must not hide an existing diagnosis."""
    value = "text/; charset=utf-8 (unfinished"
    mail = mailparser.parse_from_string(_message(value, "hello"))
    assert mail.has_defects
    assert mail.body == "hello"
    assert mail.defects[0]["mime-headers"] == [
        "MimeHeaderDefect: part 0, content-type[0]: empty-subtype, "
        f"invalid-media-type: unclosed comment; raw={value!r}"
    ]


@pytest.mark.parametrize("tail", ["", "; boundary*2=C"])
def test_split_continuation_does_not_create_new_boundary(tail):
    """Keep neighbouring parameters without joining leftover sections."""
    value = (
        "multipart/mixed; boundary*0=A; BOUNDARY*1=B(c)X"
        + tail
        + "; charset=us-ascii; name*0=one; name*1=two"
    )
    mail = mailparser.parse_from_bytes(_message(value, "hello").encode())
    assert mail.message is not None
    assert mail.message.get_boundary() is None
    assert mail.mime_tree[0]["boundary"] is None
    assert mail.mime_tree[0]["charset"] == "us-ascii"
    assert mail.message.get_filename() == "onetwo"
    assert mail.mime_tree[0]["content_type_raw"] == value
    assert mail.message.get_payload() == "hello"
    assert any(
        f"invalid-media-type: split parameter; raw={value!r}" in detail
        for defect in mail.defects
        for detail in defect.get("mime-headers", [])
    )
