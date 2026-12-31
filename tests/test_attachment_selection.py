"""Forensic extraction is independent of MIME presentation."""

import base64
import email
import json

import pytest
from parse_routes import PARSE_ROUTES, parse_route

import mailparser

_HEADERS = (
    "From: demo@sender.example\r\n"
    "Date: Thu, 01 Oct 2026 12:00:00 +0000\r\n"
    "MIME-Version: 1.0\r\n"
)


def _mixed(headers, payload="abc"):
    return (
        _HEADERS + "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
        "--b\r\nContent-Type: text/plain\r\n\r\nHi\r\n"
        f"--b\r\n{headers}\r\n\r\n{payload}\r\n"
        "--b\r\nContent-Disposition: attachment; filename=next.txt\r\n"
        "\r\nnext\r\n--b--\r\n"
    )


@pytest.mark.parametrize("route", PARSE_ROUTES)
@pytest.mark.parametrize("params", ["", "; charset=iso-8859-1"])
def test_unnamed_bytes(route, params, tmp_path):
    """Issue 216: the charset cannot turn an opaque file into text."""
    raw = _mixed(
        f"Content-Type: application/octet-stream{params}\r\n"
        "Content-Transfer-Encoding: base64",
        "AID/",
    )
    mail = parse_route(raw, route, tmp_path / "input.eml")
    assert mail.body == "Hi"
    assert mail.text_not_managed == []
    assert not mail.has_defects
    item, neighbour = mail.attachments
    assert neighbour["filename"] == "next.txt"
    assert item["filename"] == item["safe_filename"] == "part-2.bin"
    assert item["content-disposition"] == item["content-id"] == ""
    assert item["charset"] == ("iso-8859-1" if params else None)
    assert item["binary"]
    assert base64.b64decode(item["payload"]) == b"\x00\x80\xff"
    assert json.loads(mail.mail_json)["attachments"] == mail.attachments
    node = mail.mime_tree[2]
    assert node["roles"] == ["attachment"]
    assert node["attachment"] == 0
    assert node["filename"] is node["content_disposition"] is None
    assert node["size"] == 3
    assert node["defects"] == []
    mail.write_attachments(tmp_path)
    assert (tmp_path / "part-2.bin").read_bytes() == b"\x00\x80\xff"
    assert (tmp_path / "next.txt").read_bytes() == b"next"


@pytest.mark.parametrize(
    "media", ["image/png", "audio/basic", "video/mpeg", "application/html"]
)
@pytest.mark.parametrize(
    ("cte", "payload"),
    [("quoted-printable", b"=00=80=FF"), ("binary", b"\x00\x80\xff")],
)
def test_inline_bytes(media, cte, payload):
    """An inline resource keeps its disposition and its exact bytes."""
    source = (
        _HEADERS + f"Content-Type: {media}\r\n"
        f"Content-Transfer-Encoding: {cte}\r\n"
        "Content-Disposition: inline\r\n\r\n"
    ).encode() + payload
    mail = mailparser.parse_from_bytes(source)
    (item,) = mail.attachments
    assert item["mail_content_type"] == media
    assert item["content-disposition"] == "inline"
    assert base64.b64decode(item["payload"]) == b"\x00\x80\xff"
    assert not mail.body and not mail.has_defects


def test_generated_name_collision(tmp_path):
    """Generated names pass through the same batch deduplication."""
    raw = _mixed("Content-Type: application/pdf")
    mail = mailparser.parse_from_string(raw.replace("next.txt", "part-2.bin"))
    mail.write_attachments(tmp_path)
    assert sorted(p.read_bytes() for p in tmp_path.iterdir()) == [
        b"abc",
        b"next",
    ]


@pytest.mark.parametrize(
    ("value", "body", "disposition"),
    [
        ("(info) AtTaChMeNt (copy)", "Hi", "attachment"),
        ("x-custom", "Hi", "x-custom"),
        ('inline; filename (info) = "note(1).txt"', None, "inline"),
        (
            "inline (a (b));\r\n \tfilename*=utf-8''note%281%29.txt",
            None,
            "inline",
        ),
    ],
)
def test_disposition(value, body, disposition):
    """Read comments outside quotes and preserve the original field."""
    raw = _mixed(f"Content-Type: text/plain\r\nContent-Disposition: {value}")
    for mail in (
        mailparser.parse_from_string(raw),
        mailparser.MailParser(email.message_from_string(raw)),
    ):
        assert not mail.has_defects
        item, _ = mail.attachments
        assert item["content-disposition"] == value
        assert mail.mime_tree[2]["content_disposition"] == disposition
        if body is None:
            assert item["filename"] == "note(1).txt"
            assert mail.text_plain == ["Hi", "abc"]
        else:
            assert mail.body == body


def test_unknown_encoding():
    """RFC 2045 section 6.4 makes an unknown mechanism opaque."""
    mail = mailparser.parse_from_string(
        _mixed(
            "Content-Type: text/plain\r\nContent-Disposition: inline\r\n"
            "Content-Transfer-Encoding: x-example"
        )
    )
    assert mail.body == "Hi"
    item, _ = mail.attachments
    assert base64.b64decode(item["payload"]) == b"abc"
    assert mail.mime_tree[2]["content_transfer_encoding"] == "x-example"
    assert not mail.has_defects


def test_duplicate_disposition():
    """The first field wins and the conflicting evidence is retained."""
    raw = _mixed(
        "Content-Disposition: inline\r\nContent-Disposition: attachment"
    )
    mail = mailparser.parse_from_string(raw)
    assert mail.has_defects
    assert mail.mime_tree[2]["content_disposition"] == "inline"
    assert mail.mime_tree[2]["defects"] == ["MimeHeaderDefect"]
    assert mail.mime_tree[3]["defects"] == []
    assert "content-disposition[1]: duplicate-content-disposition" in str(
        mail.defects
    )
    assert "raw='attachment'" in str(mail.defects)
    assert mail.text_plain == ["Hi", "abc"]
    assert base64.b64decode(mail.attachments[0]["payload"]) == b"abc"


def test_named_message():
    """Keep the container copy and the original child structure."""
    mail = mailparser.parse_from_string(
        _mixed(
            "Content-Type: message/rfc822; name=note.eml", _HEADERS + "\r\nabc"
        )
    )
    item, neighbour = mail.attachments
    assert item["filename"] == "note.eml"
    assert "abc" in item["payload"]
    assert neighbour["filename"] == "next.txt"
    assert mail.mime_tree[2]["roles"] == ["container", "attachment"]
    assert mail.mime_tree[3]["parent"] == 2
    assert not mail.has_defects


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("inline; filename=note(1).txt", "split parameter"),
        ("inline (unfinished", "unclosed comment"),
        ("att(comment)achment", "invalid token"),
    ],
)
def test_ambiguous_disposition(value, reason):
    """Keep a file view without joining tokens across a comment."""
    raw = _mixed(f"Content-Disposition: {value}")
    mail = mailparser.parse_from_string(raw)
    item, neighbour = mail.attachments
    assert neighbour["filename"] == "next.txt"
    assert item["content-disposition"] == value
    assert base64.b64decode(item["payload"]) == b"abc"
    assert mail.has_defects
    assert mail.mime_tree[2]["filename"] is None
    assert mail.mime_tree[2]["content_disposition"] != "attachment"
    assert mail.mime_tree[2]["defects"] == ["MimeHeaderDefect"]
    assert mail.mime_tree[3]["defects"] == []
    (detail,) = mail.defects[0]["mime-headers"]
    assert f"invalid-content-disposition: {reason}" in detail
    assert detail.endswith(f"raw={value!r}")


def test_obsolete_folding_around_disposition():
    """RFC 5322 section 4.2 permits consecutive folds for receivers."""
    raw = _mixed("Content-Disposition: (x)\r\n \r\n\tattachment")
    mail = mailparser.parse_from_string(raw)
    assert not mail.has_defects
    assert mail.mime_tree[2]["content_disposition"] == "attachment"
    assert mail.body == "Hi"
    assert base64.b64decode(mail.attachments[0]["payload"]) == b"abc"


def test_named_inline_multipart():
    """Export a named container without losing its child's own entry."""
    mail = mailparser.parse_from_string(
        _mixed(
            "Content-Type: multipart/mixed; boundary=i\r\n"
            "Content-Disposition: inline; filename=bundle.mime",
            "--i\r\nContent-Type: image/png\r\n\r\nabc\r\n--i--",
        )
    )
    container, image, neighbour = mail.attachments
    assert container["filename"] == "bundle.mime"
    assert "abc" in container["payload"]
    assert base64.b64decode(image["payload"]) == b"abc"
    assert neighbour["filename"] == "next.txt"
    assert [part["attachment"] for part in mail.mime_tree] == [
        None,
        None,
        0,
        1,
        2,
    ]
    assert not mail.has_defects
