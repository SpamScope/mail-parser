"""UUEncode data outside the decoded block stays visible to analysts."""

import base64
import email
import json

import pytest

import mailparser

_CTE = "Content-Transfer-Encoding: x-uuencode\r\n\r\n"
_CAT = "begin 644 a.bin\r\n#0V%T\r\n`\r\nend\r\n"
_DOG = "begin 644 b.bin\r\n#1&]G\r\n`\r\nend\r\n"
_SAMPLE = _CAT + "HIDDEN\r\n" + _DOG


@pytest.mark.parametrize("as_bytes", [True, False])
@pytest.mark.parametrize("attachment", [True, False])
def test_second_block_is_evidence(as_bytes, attachment, tmp_path):
    """Report the remainder without combining or writing unrelated data."""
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
        (item,) = mail.attachments
        assert base64.b64decode(item["payload"]) == b"Cat"
        mail.write_attachments(tmp_path)
        assert list(tmp_path.iterdir()) == [tmp_path / "a.bin"]
        assert (tmp_path / "a.bin").read_bytes() == b"Cat"
    else:
        assert mail.body == "Cat"
        assert not mail.attachments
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


@pytest.mark.parametrize(
    "payload, reason",
    [
        ("begin 888 wrong\r\n" + _CAT, "before uuencode begin"),
        ("begin 644\r\n" + _CAT, "before uuencode begin"),
        (_CAT + "text", "after uuencode end"),
        (_CAT + _DOG * 1000, "after uuencode end"),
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
