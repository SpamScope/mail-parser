"""A nested boundary must not match the delimiter of an enclosing part.

RFC 2046 section 5.1.1: the delimiter of a nested multipart must not
appear within the encapsulated material of the enclosing one.  The
email package compares every line with ``--B`` and an optional ``--``,
so an inner boundary ``B`` or ``B--`` closes the enclosing ``B`` at the
first delimiter of the inner part and hides what follows.  The defect is
reported on the inner part and names the enclosing one.
"""

import pytest

import mailparser
from mailparser.core import _EnclosingBoundaries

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

    assert _mime_defects(mail) == [
        "MimeHeaderDefect: part 2, invalid-boundary-parameter: "
        "trailing space; raw='a--  '",
        _clash("a--", 2, 0),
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
