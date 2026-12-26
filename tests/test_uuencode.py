"""UUEncode data outside the decoded block stays visible to analysts."""

import base64
import binascii
import email
import json

import pytest

import mailparser
from mailparser import uuencode

_CTE = "Content-Transfer-Encoding: x-uuencode\r\n\r\n"
_CAT = "begin 644 a.bin\r\n#0V%T\r\n`\r\nend\r\n"
_DOG = "begin 644 b.bin\r\n#1&]G\r\n`\r\nend\r\n"
_SAMPLE = _CAT + "HIDDEN\r\n" + _DOG


@pytest.mark.parametrize("as_bytes", [True, False])
@pytest.mark.parametrize("attachment", [True, False])
def test_second_block_is_evidence(as_bytes, attachment, tmp_path):
    """Export a separate file for the second complete block."""
    headers = (
        "Content-Type: application/octet-stream\r\n"
        "Content-Disposition: attachment; filename=a.bin\r\n"
        if attachment
        else "Content-Type: text/plain\r\n"
    )
    source = headers + _CTE + _SAMPLE
    mail = (
        mailparser.parse_from_bytes(source.encode())
        if as_bytes
        else mailparser.parse_from_string(source)
    )
    if attachment:
        assert mail.body == ""
        item, extra = mail.attachments
        assert item["recovered"] is False
        assert base64.b64decode(item["payload"]) == b"Cat"
        expected = {"a.bin": b"Cat", "b.bin": b"Dog"}
    else:
        assert mail.body == "Cat"
        (extra,) = mail.attachments
        expected = {"b.bin": b"Dog"}
    assert extra["filename"] == extra["safe_filename"] == "b.bin"
    assert extra["source_part"] == 0
    assert extra["recovery_method"] == "uuencode-additional-block"
    assert extra["recovered"] is True
    assert base64.b64decode(extra["payload"]) == b"Dog"
    mail.write_attachments(tmp_path)
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == expected
    assert len(mail.mime_tree) == 1
    assert mail.mime_tree[0]["recovered_attachments"] == [int(attachment)]
    assert mail.mime_tree[0]["attachment"] == (0 if attachment else None)
    (entry,) = mail.payload_encoding_defects
    assert entry == {
        "part": 0,
        "reason": "uuencode-multiple-blocks",
        "blocks_found": 2,
        "blocks_recovered": 1,
        "residual_text": "HIDDEN\r\n",
        "truncated": False,
        "recovered": True,
    }
    for value in (mail.mail_json, mail.mail_partial_json):
        parsed = json.loads(value)
        assert parsed["payload_encoding_defects"] == [entry]
        assert parsed["attachments"] == mail.attachments
    assert mail.has_defects
    assert mail.defects_categories == {"PayloadEncodingDefect"}
    assert mail.mime_tree[0]["defects"] == ["PayloadEncodingDefect"]
    assert mail.mime_tree[0]["size"] == 3
    assert mail.message is not None
    assert mail.message.get_payload() == _SAMPLE
    assert _SAMPLE.replace("\r\n", "\n") in mail.message_as_string
    output = json.loads(mail.mail_json)
    assert output["has_defects"] is True
    assert output["defects"] == mail.defects
    (detail,) = mail.defects
    assert "part 0, non-blank data after uuencode end" in str(detail)


@pytest.mark.parametrize(
    "encoding", ["x-uuencode", "UUEncode", "uue", "X-UUE", "x-uue (old)"]
)
def test_inline_uuencode_once_per_part(encoding):
    """Preserve both inline views and attribute the defect to one part."""
    source = (
        "Content-Type: multipart/mixed; boundary=X\r\n\r\n"
        "--X\r\nContent-Type: text/plain\r\n"
        "Content-Disposition: inline; filename=a.bin\r\n"
        f"Content-Transfer-Encoding: {encoding}\r\n\r\n"
        "preamble\r\n" + _CAT + "--X\r\n\r\nnext\r\n--X--\r\n"
    )
    part = email.message_from_string(source)
    mail = mailparser.MailParser(part)
    assert mail.text_plain == ["Cat", "next"]
    assert base64.b64decode(mail.attachments[0]["payload"]) == b"Cat"
    assert [p["defects"] for p in mail.mime_tree] == [
        [],
        ["PayloadEncodingDefect"],
        [],
    ]
    (detail,) = mail.defects
    assert "part 1, non-blank data before uuencode begin" in str(detail)
    _, inline, neighbor = part.walk()
    assert inline.defects == neighbor.defects == []


@pytest.mark.parametrize(
    "encoding", ["x-uuencode", "x-uuencode \r\n \r\n\t(legacy)"]
)
def test_single_block_with_padding(encoding):
    """Ordinary and obsolete folding allow a single padded block."""
    mail = mailparser.parse_from_string(
        f"Content-Transfer-Encoding: {encoding}\r\n\r\n"
        " \t\r\n" + _CAT + "\t \r\n"
    )
    assert mail.body == "Cat"
    assert not mail.has_defects
    assert mail.payload_encoding_defects == []
    assert "payload_encoding_defects" not in mail.mail
    assert "recovered_attachments" not in mail.mime_tree[0]


@pytest.mark.parametrize(
    "payload, reason",
    [
        ("begin 888 wrong\r\n" + _CAT, "before uuencode begin"),
        ("begin 644\r\n" + _CAT, "before uuencode begin"),
        (_CAT + "text", "after uuencode end"),
        (_CAT + "text" * 1000, "after uuencode end"),
        ("no block", "missing uuencode begin"),
        ("begin 644 a\r\n#0V%T\r\n", "missing uuencode end"),
    ],
)
def test_uuencode_framing(payload, reason):
    """Keep ambiguous input available with one bounded diagnostic."""
    mail = mailparser.parse_from_string(_CTE + payload)
    assert mail.message is not None
    assert mail.message.get_payload() == payload
    assert mail.has_defects
    (detail,) = mail.defects
    assert reason in str(detail)
    assert len(str(detail)) < 240
    if payload == "no block":
        assert mail.body == payload


def test_both_sides_of_block_with_obsolete_line_breaks():
    """Flag both ends even if Unicode text required a wire fallback."""
    payload = "café\n" + _SAMPLE.replace("\r\n", "\n")
    mail = mailparser.parse_from_string(_CTE + payload)
    assert mail.body == "Cat"
    assert mail.message is not None
    assert mail.message.get_payload() == payload
    assert mail.has_defects
    assert len(mail.defects) == 2
    assert "before uuencode begin, non-blank data after uuencode end" in str(
        mail.defects
    )


def test_whitespace_and_false_delimiters():
    """Only CR and LF split lines, even in a bytes payload."""
    payload = _CAT.replace("end\r\n", "\tend \r\n") + "\x00\r\n"
    mail = mailparser.parse_from_bytes((_CTE + payload).encode())
    assert mail.body == "Cat"
    assert mail.has_defects
    assert "after uuencode end" in str(mail.defects)


def _block(name, data):
    """Build a complete test block from at most 45 bytes."""
    encoded = binascii.b2a_uu(data).decode("ascii").rstrip("\n")
    return f"begin 600 {name}\r\n{encoded}\r\n \r\nend\r\n"


@pytest.mark.parametrize(
    "encoding", ["X-UUEncode (old)", "uue", "x-uue", "uuencode"]
)
def test_inline_recovery_and_neighbor(encoding):
    """Both inline views share one recovery and stable MIME positions."""
    source = (
        "Content-Type: multipart/mixed; boundary=X\r\n"
        "payload_encoding_defects: sender\r\n\r\n"
        "--X\r\nContent-Type: text/plain\r\n"
        "Content-Disposition: inline; filename=a.bin\r\n"
        f"Content-Transfer-Encoding: {encoding}\r\n\r\n"
        "before\r\n"
        + _SAMPLE
        + _block("c file", b"\x00\xff")
        + "after\r\n--X\r\nContent-Disposition: attachment; "
        "filename=next\r\n\r\nnext\r\n--X--\r\n"
    )
    message = email.message_from_string(source)
    mail = mailparser.MailParser(message)
    for _ in range(2):
        assert mail.text_plain == ["Cat"]
        assert [base64.b64decode(a["payload"]) for a in mail.attachments] == [
            b"Cat",
            b"Dog",
            b"\x00\xff",
            b"next",
        ]
        assert mail.attachments[2]["filename"] == "c file"
        assert mail.attachments[2]["source_part"] == 1
        root, inline, neighbor = mail.mime_tree
        assert inline["attachment"] == 0
        assert inline["recovered_attachments"] == [1, 2]
        assert neighbor["attachment"] == 3
        assert root["defects"] == neighbor["defects"] == []
        (entry,) = mail.payload_encoding_defects
        assert entry["blocks_found"] == 3
        assert entry["blocks_recovered"] == 2
        assert entry["residual_text"] == "before\r\nHIDDEN\r\nafter"
        assert mail.headers["payload_encoding_defects"] == "sender"
        assert mail.mail["payload_encoding_defects"] == [entry]
        mail.parse()
    _, original, _ = message.walk()
    raw = original.get_payload()
    assert isinstance(raw, str) and raw.count("begin ") == 3


@pytest.mark.parametrize(
    "invalid",
    [
        _DOG.replace("#1&]G", "#1"),
        _DOG.replace("#1&]G", "#1&]~"),
        _DOG.replace("#1&]G", "#1&]G!"),
        _DOG.replace("#1&]G", "!00 !"),
        _DOG.replace("#1&]G", "!01  "),
        _DOG.replace("`\r\n", ""),
        _DOG.replace("end\r\n", ""),
        _DOG.replace("644", "888"),
        _DOG.replace("b.bin", ""),
        _DOG.replace("`\r\n", "`\r\nextra\r\n"),
    ],
)
def test_incomplete_or_invalid_extra_block_is_evidence(invalid):
    """Malformed data never becomes a file or consumes a valid sibling."""
    for tail in ("", _block("valid", b"last")):
        mail = mailparser.parse_from_string(_CTE + _CAT + invalid + tail)
        assert mail.has_defects
        assert mail.body == "Cat"
        assert len(mail.attachments) == bool(tail)
        if tail:
            assert mail.attachments[0]["filename"] == "valid"
        (entry,) = mail.payload_encoding_defects
        assert entry["residual_text"] == invalid
        assert entry["recovered"] is bool(tail)
        assert mail.parser_error_defects == []


def test_overlapping_first_and_second_blocks():
    """An unclosed first block leaves the interpretation ambiguous."""
    text = _CAT.replace("end\r\n", "") + _DOG
    mail = mailparser.parse_from_string(_CTE + text)
    assert not mail.attachments
    assert mail.has_defects
    assert mail.payload_encoding_defects[0]["residual_text"] == text
    assert not mail.payload_encoding_defects[0]["recovered"]


def test_path_handling_and_duplicates(tmp_path):
    """Only safe basenames reach the writer, including duplicate names."""
    text = (
        _CTE
        + _CAT
        + _block("../file.bin", b"1")
        + _block("..\\file.bin", b"2")
        + _block("..", b"3")
        + _block("a\x00b", b"4")
    )
    mail = mailparser.parse_from_string(text)
    assert [a["safe_filename"] for a in mail.attachments] == [
        "file.bin",
        "file.bin",
        None,
        None,
    ]
    assert mail.attachments[0]["filename"] == "../file.bin"
    target = tmp_path / "out"
    target.mkdir()
    mail.write_attachments(target)
    assert {p.name: p.read_bytes() for p in target.iterdir()} == {
        "file.bin": b"1",
        "file_1.bin": b"2",
    }
    assert list(tmp_path.iterdir()) == [target]


def test_raw_names_and_residuals_are_json_safe():
    """Keep unknown octets visible and preserve line boundaries."""
    text = (_CTE + _CAT + "HIDDEN\r\n" + _DOG).encode()
    text = text.replace(b"HIDDEN", b"\xff").replace(b"b.bin", b"b\xff")
    mail = mailparser.parse_from_bytes(text)
    output = json.loads(mail.mail_json.encode("utf-8"))
    assert output["attachments"][0]["filename"] == r"b\xff"
    (entry,) = output["payload_encoding_defects"]
    assert entry["residual_text"] == "\\xff\r\n"
    assert mail.parser_error_defects == []


@pytest.mark.parametrize("size", [0, 1, 2, 3, 44, 45, 256])
def test_multiline_binary_data(size):
    """Decode exact octets, including padding and an empty file."""
    data = bytes(range(size))
    lines = "".join(
        binascii.b2a_uu(data[i : i + 45], backtick=True).decode()
        for i in range(0, size, 45)
    )
    text = _CTE + _CAT + "begin 644 name\n" + lines + "`\nend"
    mail = mailparser.parse_from_string(text)
    (item,) = mail.attachments
    assert base64.b64decode(item["payload"]) == data
    assert mail.payload_encoding_defects[0]["residual_text"] == ""


def test_file_limit_and_bounded_residual():
    """An arbitrary number of valid blocks yields bounded extra output."""
    mail = mailparser.parse_from_string(_CTE + _CAT + _DOG * 1000)
    assert len(mail.attachments) == uuencode._FILE_LIMIT
    (entry,) = mail.payload_encoding_defects
    assert entry["blocks_found"] == 1001
    assert entry["blocks_recovered"] == uuencode._FILE_LIMIT
    assert entry["truncated"]
    assert len(entry["residual_text"]) == uuencode._RESIDUAL_LIMIT
    (limit,) = mail.resource_limit_defects
    assert limit["reason"] == "uuencode-recovery-limit"
    assert limit["part"] == 0


@pytest.mark.parametrize(
    "limit, value", [("_BYTE_LIMIT", 4), ("_FILE_LIMIT", 1)]
)
def test_budget_is_shared_across_parts(monkeypatch, limit, value):
    """The same message budget applies to every MIME leaf."""
    monkeypatch.setattr(uuencode, limit, value)
    source = (
        "Content-Type: multipart/mixed; boundary=X\r\n\r\n"
        + ("--X\r\n" + _CTE + _SAMPLE) * 2
        + "--X--\r\n"
    )
    mail = mailparser.parse_from_string(source)
    assert mail.text_plain == ["Cat", "Cat"]
    (extra,) = mail.attachments
    assert extra["source_part"] == 1
    assert mail.resource_limit_defects[0]["part"] == 2
    assert not mail.payload_encoding_defects[1]["recovered"]
    assert "b.bin" in mail.payload_encoding_defects[1]["residual_text"]
    assert mail.mime_tree[2]["defects"] == [
        "PayloadEncodingDefect",
        "ResourceLimitDefect",
    ]
