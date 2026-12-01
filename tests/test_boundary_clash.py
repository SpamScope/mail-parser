"""A nested boundary must not match the delimiter of an enclosing part.

RFC 2046 section 5.1.1: the delimiter of a nested multipart must not
appear within the encapsulated material of the enclosing one.  The
email package compares every line with ``--B`` and an optional ``--``,
so an inner boundary ``B`` or ``B--`` closes the enclosing ``B`` at the
first delimiter of the inner part and hides what follows.  The defect is
reported on the inner part and names the enclosing one.
"""

import time
from email.message import Message

import pytest

import mailparser
from mailparser.core import MailParser, _EnclosingBoundaries

_HEADERS = (
    "From: sender@example.com\r\nTo: victim@example.com\r\n"
    "Subject: test\r\nDate: Mon, 30 Nov 2026 19:00:00 +0100\r\n"
    "Message-ID: <t@example.com>\r\nMIME-Version: 1.0\r\n"
)
_FACTORIES = pytest.mark.parametrize("factory", ["bytes", "string"])


def _nested(inner, outer="a"):
    return (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="{outer}"\r\n\r\n'
        f"--{outer}\r\nContent-Type: text/plain\r\n\r\nouter text\r\n"
        f"--{outer}\r\n"
        f'Content-Type: multipart/mixed; boundary="{inner}"\r\n\r\n'
        f"--{inner}\r\nContent-Type: text/plain\r\n\r\ninner text\r\n"
        f"--{inner}\r\nContent-Type: application/octet-stream; "
        'name="h.bin"\r\nContent-Disposition: attachment; '
        f'filename="h.bin"\r\n\r\nHIDDEN\r\n--{inner}--\r\n--{outer}--\r\n'
    )


def _parse(raw, factory):
    if factory == "bytes":
        return mailparser.parse_from_bytes(raw.encode("utf-8"))
    return mailparser.parse_from_string(raw)


def _clash(boundary, part, enclosing):
    return (
        f"MimeHeaderDefect: part {part}, invalid-boundary-parameter: "
        f"matches the delimiter of part {enclosing}; raw={boundary!r}"
    )


def _mime_defects(mail):
    return [
        detail
        for defect in mail.defects
        for detail in defect.get("mime-headers", [])
    ]


@_FACTORIES
def test_inner_boundary_with_the_close_delimiter(factory):
    """``a--`` ends the outer part at the first line of the inner one."""
    mail = _parse(_nested("a--"), factory)

    assert mail.has_defects is True
    assert mail.defects_categories == {
        "StartBoundaryNotFoundDefect",
        "MimeHeaderDefect",
    }
    assert _mime_defects(mail) == [_clash("a--", 2, 0)]
    assert "MimeHeaderDefect" in mail.mime_tree[2]["defects"]
    assert mail.mime_tree[0]["defects"] == []
    # The text stays in the epilogue of the outer part: not lost, but
    # not split either.
    assert mail.message is not None
    assert "h.bin" in str(mail.message.epilogue)
    mail.mail_json.encode("utf-8")


@_FACTORIES
def test_inner_boundary_equal_to_the_outer_one(factory):
    """The attachment is recovered, and the reuse is reported."""
    mail = _parse(_nested("a"), factory)

    assert [item["filename"] for item in mail.attachments] == ["h.bin"]
    assert _mime_defects(mail) == [_clash("a", 2, 0)]


@_FACTORIES
@pytest.mark.parametrize("inner", ["-a", "b", "a---", "aa", "a-", "A"])
def test_distinct_boundaries_are_clean(inner, factory):
    """Only the two forms the email package confuses are reported."""
    mail = _parse(_nested(inner), factory)

    assert mail.has_defects is False
    assert [item["filename"] for item in mail.attachments] == ["h.bin"]


@_FACTORIES
def test_trailing_whitespace_of_the_declared_value(factory):
    """The email package strips it, so the delimiters still clash."""
    mail = _parse(_nested("a--  "), factory)

    # Part 3 is the container rebuilt from the epilogue with the
    # Content-Type of part 2 as sent, so it carries that violation too.
    assert _mime_defects(mail) == [
        "MimeHeaderDefect: part 2, invalid-boundary-parameter: "
        "trailing space; raw='a--  '",
        _clash("a--", 2, 0),
        "MimeHeaderDefect: part 3, invalid-boundary-parameter: "
        "trailing space; raw='a--  '",
    ]


def test_innermost_matching_ancestor_is_named():
    """Two open ancestors share a boundary: the innermost one is named."""
    open_parts = _EnclosingBoundaries()

    assert open_parts.enter(0, None, "x") is None
    assert open_parts.enter(1, 0, "x") == 0
    assert open_parts.enter(2, 1, "x--") == 1
    assert open_parts.enter(3, 1, "y") is None
    # Back out to the root: parts 1 to 3 are closed, so ``x`` clashes
    # with the root only.
    assert open_parts.enter(4, 0, "x") == 0


def test_left_branch_is_forgotten():
    """The boundaries of a branch the walk has left are no ancestors."""
    open_parts = _EnclosingBoundaries()

    assert open_parts.enter(0, None, "o") is None
    assert open_parts.enter(1, 0, "p") is None
    assert open_parts.enter(2, 1, "q") is None
    assert open_parts.enter(3, 0, "q") is None
    assert open_parts.enter(4, 0, "p--") is None
    assert open_parts.enter(5, 0, "o--") == 0


def test_part_without_boundary_is_no_clash():
    """An encapsulated message clashes with none."""
    open_parts = _EnclosingBoundaries()

    assert open_parts.enter(0, None, "a") is None
    assert open_parts.enter(1, 0, None) is None
    assert open_parts.enter(2, 1, "b") is None


def test_empty_boundary_is_a_boundary():
    """``""`` delimits with ``--`` and ``----``: it clashes as any other."""
    open_parts = _EnclosingBoundaries()

    assert open_parts.enter(0, None, "") is None
    assert open_parts.enter(1, 0, "--") == 0
    assert open_parts.enter(2, 0, "") == 0
    assert open_parts.enter(3, 0, "-") is None


@_FACTORIES
@pytest.mark.parametrize(
    ("outer", "inner", "clashes"),
    [("", "--", True), ("", "", True), ("", "-", False)],
)
def test_empty_outer_boundary_clash(factory, outer, inner, clashes):
    """RFC 2046 section 5.1.1: the inner ``----`` ends the outer ``""``."""
    mail = _parse(_nested(inner, outer), factory)

    expected = [_clash(inner, 2, 0)] if clashes else []
    assert [d for d in _mime_defects(mail) if "matches" in d] == expected
    assert mail.has_defects is True
    assert "part 0, invalid-boundary-parameter: empty; raw=''" in " ".join(
        _mime_defects(mail)
    )


@_FACTORIES
def test_sibling_containers_may_share_a_boundary(factory):
    """Left a part, its boundary is free again for the next sibling."""
    one = (
        'Content-Type: multipart/mixed; boundary="x"\r\n\r\n'
        "--x\r\nContent-Type: text/plain\r\n\r\nt\r\n--x--\r\n"
    )
    raw = (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="o"\r\n\r\n'
        f"--o\r\n{one}--o\r\n{one}--o--\r\n"
    )
    mail = _parse(raw, factory)

    assert mail.has_defects is False


@_FACTORIES
def test_cousin_may_reuse_a_boundary_of_a_closed_branch(factory):
    """A boundary left behind with its branch is no ancestor."""
    leaf = "Content-Type: text/plain\r\n\r\nt\r\n"
    raw = (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="o"\r\n\r\n'
        '--o\r\nContent-Type: multipart/mixed; boundary="p"\r\n\r\n'
        f'--p\r\nContent-Type: multipart/mixed; boundary="q"\r\n\r\n'
        f"--q\r\n{leaf}--q--\r\n--p--\r\n"
        '--o\r\nContent-Type: multipart/mixed; boundary="q"\r\n\r\n'
        f"--q\r\n{leaf}--q--\r\n--o--\r\n"
    )
    mail = _parse(raw, factory)

    assert mail.has_defects is False


@_FACTORIES
def test_container_between_the_two_parts(factory):
    """An encapsulated message does not hide the enclosing boundary."""
    raw = (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="a"\r\n\r\n'
        "--a\r\nContent-Type: message/rfc822\r\n\r\n"
        "Subject: inner\r\n"
        'Content-Type: multipart/mixed; boundary="a"\r\n\r\n'
        "--a\r\nContent-Type: text/plain\r\n\r\nx\r\n--a--\r\n"
        "--a--\r\n"
    )
    mail = _parse(raw, factory)

    assert _mime_defects(mail) == [_clash("a", 2, 0)]


def test_deep_chain_is_linear():
    """A deep chain of distinct boundaries is walked without a clash."""
    depth = 200
    raw = _HEADERS
    for level in range(depth):
        raw += (
            f'Content-Type: multipart/mixed; boundary="b{level}"\r\n\r\n'
            f"--b{level}\r\n"
        )
    raw += "Content-Type: text/plain\r\n\r\nx\r\n"
    for level in reversed(range(depth)):
        raw += f"--b{level}--\r\n"
    mail = mailparser.parse_from_string(raw)

    assert len(mail.mime_tree) == depth + 1
    assert mail.has_defects is False


def test_clash_at_depth_names_the_enclosing_part():
    """Only the part declaring the boundary is named, whatever the depth."""
    depth = 150
    raw = _HEADERS
    for level in range(depth):
        raw += (
            f'Content-Type: multipart/mixed; boundary="b{level}"\r\n\r\n'
            f"--b{level}\r\n"
        )
    raw += (
        'Content-Type: multipart/mixed; boundary="b0--"\r\n\r\n'
        "--b0--\r\nContent-Type: text/plain\r\n\r\nx\r\n"
    )
    mail = mailparser.parse_from_string(raw)

    assert any(
        f"part {depth}, " in detail and "delimiter of part 0" in detail
        for detail in _mime_defects(mail)
    )


@_FACTORIES
@pytest.mark.parametrize(("outer", "inner"), [("X--", "X"), ("X----", "X--")])
def test_inner_boundary_closing_in_the_enclosing_delimiter(
    outer, inner, factory
):
    """``--B--`` is the delimiter line of an enclosing ``B--``."""
    mail = _parse(_nested(inner, outer=outer), factory)

    assert _clash(inner, 2, 0) in _mime_defects(mail)


def test_distinct_non_ascii_boundaries_of_bytes_are_no_clash():
    """Two octets that show alike are two boundaries."""
    raw = (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="\xe9"\r\n\r\n'
        f'--\xe9\r\nContent-Type: multipart/mixed; boundary="\xe8"\r\n\r\n'
        "--\xe8\r\nContent-Type: text/plain\r\n\r\nx\r\n--\xe8--\r\n"
        "--\xe9--\r\n"
    ).encode("latin-1")
    mail = mailparser.parse_from_bytes(raw)

    assert not any("matches" in d for d in _mime_defects(mail))
    assert len(mail.mime_tree) == 3


_TEXT = "Content-Type: text/plain\r\n\r\nhidden text\r\n"
_EXE = (
    "Content-Type: application/octet-stream; name=evil.exe\r\n"
    "Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n"
)


def _closing_clash(outer="a", tail=""):
    """The inner part declares ``outer--``: its parts hide in the epilogue.

    ``tail`` is what follows the close delimiter of the inner part.
    """
    inner = outer + "--"
    return (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="{outer}"\r\n\r\n'
        f"--{outer}\r\n"
        f'Content-Type: multipart/mixed; boundary="{inner}"\r\n\r\n'
        f"--{outer}--\r\n{_TEXT}--{inner}\r\n{_EXE}--{inner}--\r\n"
        f"--{outer}--\r\n{tail}"
    )


def _lf(raw):
    return raw.replace("\r\n", "\n")


def _filenames(mail):
    return [item["filename"] for item in mail.attachments]


@_FACTORIES
@pytest.mark.parametrize("newline", ["crlf", "lf"])
def test_close_delimiter_clash_is_recovered(factory, newline):
    """Both parts the inner multipart holds are read, the defects stay."""
    raw = _closing_clash()
    if newline == "lf":
        raw = _lf(raw)
    mail = _parse(raw, factory)

    assert _filenames(mail) == ["evil.exe"]
    assert "hidden text" in mail.body
    assert mail.has_defects is True
    assert {"StartBoundaryNotFoundDefect", "MimeHeaderDefect"} <= (
        mail.defects_categories
    )
    assert _clash("a--", 1, 0) in _mime_defects(mail)
    tree = [
        (e["index"], e["parent"], e["content_type"], e["recovered"])
        for e in mail.mime_tree
    ]
    assert tree[:2] == [
        (0, None, "multipart/mixed", False),
        (1, 0, "multipart/mixed", False),
    ]
    assert tree[2:] == [
        (2, 1, "multipart/mixed", True),
        (3, 2, "text/plain", True),
        (4, 2, "application/octet-stream", True),
    ]
    # The message is read, never rewritten.
    assert mail.message is not None
    assert str(mail.message.epilogue).startswith("Content-Type: text/plain")
    mail.mail_json.encode("utf-8")


def test_both_entry_points_read_alike():
    """The str and the bytes input recover the same parts."""
    one = _parse(_closing_clash(), "string")
    two = _parse(_closing_clash(), "bytes")

    assert _filenames(one) == _filenames(two)
    assert one.body == two.body
    assert one.mime_tree == two.mime_tree


@_FACTORIES
def test_text_after_the_inner_close_stays_the_ancestor_epilogue(factory):
    """What follows ``--a----`` is not read as part of the inner part."""
    raw = _closing_clash(tail="Content-Type: text/plain\r\n\r\nafter\r\n")
    mail = _parse(raw, factory)

    assert _filenames(mail) == ["evil.exe"]
    assert "after" not in mail.body
    assert len(mail.mime_tree) == 5
    assert mail.message is not None
    assert "after" in str(mail.message.epilogue)


@_FACTORIES
def test_truncated_inner_close_recovers_what_is_there(factory):
    """No ``--a----``: the lines up to the end are the inner parts."""
    raw = (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="a"\r\n\r\n'
        '--a\r\nContent-Type: multipart/mixed; boundary="a--"\r\n\r\n'
        f"--a--\r\n{_TEXT}--a--\r\n{_EXE}"
    )
    mail = _parse(raw, factory)

    assert _filenames(mail) == ["evil.exe"]
    assert "hidden text" in mail.body
    assert mail.has_defects is True
    assert _clash("a--", 1, 0) in _mime_defects(mail)


@_FACTORIES
def test_empty_outer_boundary_with_inner_dashes(factory):
    """``""`` delimits with ``--`` and closes with ``----``."""
    raw = (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary=""\r\n\r\n'
        '--\r\nContent-Type: multipart/mixed; boundary="--"\r\n\r\n'
        f"----\r\n{_TEXT}----\r\n{_EXE}------\r\n----\r\n"
    )
    mail = _parse(raw, factory)

    assert mail.has_defects is True
    assert _clash("--", 1, 0) in _mime_defects(mail)
    assert _filenames(mail) == ["evil.exe"]
    assert "hidden text" in mail.body


@_FACTORIES
def test_nested_ancestor_epilogue_is_read(factory):
    """The clash is with part 1: its own epilogue holds the parts."""
    raw = (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="a"\r\n\r\n'
        '--a\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n'
        '--b\r\nContent-Type: multipart/mixed; boundary="b--"\r\n\r\n'
        f"--b--\r\n{_TEXT}--b--\r\n{_EXE}--b----\r\n"
        "--a\r\nContent-Type: text/plain\r\n\r\nafter\r\n--a--\r\n"
    )
    mail = _parse(raw, factory)

    assert _filenames(mail) == ["evil.exe"]
    assert "hidden text" in mail.body
    assert "after" in mail.body
    assert _clash("b--", 2, 1) in _mime_defects(mail)
    assert [e["recovered"] for e in mail.mime_tree].count(True) == 3


@_FACTORIES
def test_conforming_and_equal_boundaries_are_unchanged(factory):
    """Distinct boundaries add no part; ``a`` keeps its recovery."""
    clean = _parse(_nested("b"), factory)
    equal = _parse(_nested("a"), factory)

    assert clean.has_defects is False
    assert len(clean.mime_tree) == 5
    assert _filenames(equal) == ["h.bin"]


def _timed(raw):
    start = time.perf_counter()
    mail = mailparser.parse_from_string(raw)
    return mail, time.perf_counter() - start


def test_large_epilogue_is_linear():
    """A 1 MB epilogue costs about twice a 512 KB one."""
    pad = "filler line of the inner part\r\n"

    def raw(size):
        return _closing_clash().replace(
            "--a--\r\nContent-Type: text/plain",
            "--a--\r\n"
            + pad * (size // len(pad))
            + "\r\nContent-Type: text/plain",
            1,
        )

    _timed(raw(1000))
    small = min(_timed(raw(512 * 1024))[1] for _ in range(3))
    mail, _ = _timed(raw(1024 * 1024))
    large = min(_timed(raw(1024 * 1024))[1] for _ in range(3))

    assert _filenames(mail) == ["evil.exe"]
    assert large / small < 3


def test_many_clashes_are_linear_and_clean():
    """500 parts, each clashing with its own parent, are all recovered."""
    count = 500
    raw = f'{_HEADERS}Content-Type: multipart/mixed; boundary="r"\r\n\r\n'
    for level in range(count):
        raw += (
            "--r\r\nContent-Type: multipart/mixed; "
            f'boundary="b{level}"\r\n\r\n'
            f"--b{level}\r\nContent-Type: multipart/mixed; "
            f'boundary="b{level}--"\r\n\r\n'
            f"--b{level}--\r\n{_TEXT}--b{level}--\r\n{_EXE}--b{level}----\r\n"
        )
    raw += "--r--\r\n"
    mail, _ = _timed(raw)

    assert len(_filenames(mail)) == count
    assert mail.has_defects is True
    assert "ParserErrorDefect" not in mail.defects_categories
    assert mail.parser_error_defects == []


def _sibling_clashes(count, size=100 * 1024):
    """``count`` inner parts declare ``a--``; one epilogue follows."""
    siblings = "".join(
        '--a\r\nContent-Type: multipart/mixed; boundary="a--"\r\n\r\nx\r\n'
        for _ in range(count)
    )
    pad = "A" * 76 + "\r\n"
    return (
        f'{_HEADERS}Content-Type: multipart/mixed; boundary="a"\r\n\r\n'
        f"{siblings}--a--\r\n{_EXE}{pad * (size // 78)}--a----\r\n"
    )


def test_clashing_siblings_read_the_epilogue_once():
    """Each ancestor epilogue is read once, by its last clashing child."""
    raw = _sibling_clashes(200)
    mail, _ = _timed(raw)

    assert len(mail.body) < 2 * len(raw)
    assert _filenames(mail) == ["evil.exe"]
    recovered = [e for e in mail.mime_tree if e["recovered"]]
    assert recovered[0]["parent"] == 200
    assert mail.mime_tree[200]["content_type"] == "multipart/mixed"
    assert mail.parser_error_defects == []

    _timed(_sibling_clashes(20))
    small = min(_timed(_sibling_clashes(200))[1] for _ in range(3))
    large = min(_timed(_sibling_clashes(400))[1] for _ in range(3))
    assert large / small < 3


def test_deep_chain_ending_in_a_clash_is_clean():
    """500 nested parts, the innermost clashing with the root."""
    depth = 500
    raw = f'{_HEADERS}Content-Type: multipart/mixed; boundary="b0"\r\n\r\n'
    for level in range(depth - 1):
        raw += (
            f"--b{level}\r\nContent-Type: multipart/mixed; "
            f'boundary="b{level + 1}"\r\n\r\n'
        )
    raw += (
        f"--b{depth - 1}\r\n"
        'Content-Type: multipart/mixed; boundary="b0--"\r\n\r\n'
        f"--b0--\r\n{_TEXT}--b0--\r\n{_EXE}--b0----\r\n"
    )
    mail, _ = _timed(raw)

    assert "ParserErrorDefect" not in mail.defects_categories
    assert mail.parser_error_defects == []
    assert _filenames(mail) == ["evil.exe"]


@_FACTORIES
def test_recovered_container_keeps_the_declared_subtype(factory):
    """The rebuilt container has the Content-Type the inner part sent."""
    raw = _closing_clash().replace(
        'Content-Type: multipart/mixed; boundary="a--"',
        'Content-Type: multipart/alternative; boundary="a--"; x=1',
    )
    mail = _parse(raw, factory)

    assert _filenames(mail) == ["evil.exe"]
    recovered = [e for e in mail.mime_tree if e["recovered"]]
    assert recovered[0]["content_type"] == "multipart/alternative"
    assert recovered[0]["parent"] == 1
    assert mail.parser_error_defects == []


def test_unusable_declared_type_is_quoted_by_hand():
    """A Content-Type with a bare line break is not copied."""
    part = Message()
    part["Content-Type"] = "multipart/mixed; boundary=a--\nX: y"

    assert (
        MailParser._container_type(part, 'a"--')
        == 'multipart/mixed; boundary="a\\"--"'
    )


@pytest.mark.parametrize(
    "folding,subtype",
    [
        ("\r\n ", "related"),
        ("\n ", "related"),
        ("\r ", "related"),
        ("\r\n\t", "related"),
        ("\r\n", "mixed"),
        ("\n", "mixed"),
        ("\r", "mixed"),
        ("\r\n\r\n", "mixed"),
    ],
)
def test_container_type_copies_a_folded_value_only(folding, subtype):
    """Only a break that no white space follows ends the header.

    A CRLF fold is one break followed by white space: the CR of it was
    taken for a bare break because the LF follows it, and a folded
    ``multipart/related`` was rebuilt as ``multipart/mixed``.  A caller
    built value with a real bare break still falls back (RFC 5322
    section 2.2.3).
    """
    part = Message()
    part["Content-Type"] = f'multipart/related;{folding}boundary="B--"'
    value = MailParser._container_type(part, "B--")
    if subtype == "related":
        assert value.startswith("multipart/related;")
    else:
        assert value == 'multipart/mixed; boundary="B--"'


@pytest.mark.parametrize("nl", ["\r\n", "\n"])
@_FACTORIES
def test_folded_inner_content_type_keeps_its_subtype(nl, factory):
    """The rebuilt container of a clash keeps a folded Content-Type."""
    raw = (
        f"From: a@example.com{nl}Content-Type: multipart/mixed; boundary=B"
        f"{nl}{nl}--B{nl}Content-Type: multipart/related;{nl} "
        f'boundary="B--"{nl}{nl}--B--{nl}Content-Type: '
        f"application/octet-stream; name=h1.exe{nl}{nl}TVo={nl}--B--{nl}"
        f"Content-Type: application/octet-stream; name=h2.exe{nl}{nl}"
        f"TVo={nl}--B----{nl}"
    )
    mail = _parse(raw, factory)
    assert [e["content_type"] for e in mail.mime_tree[1:3]] == [
        "multipart/related",
        "multipart/related",
    ]
    assert sorted(a["filename"] for a in mail.attachments) == [
        "h1.exe",
        "h2.exe",
    ]
