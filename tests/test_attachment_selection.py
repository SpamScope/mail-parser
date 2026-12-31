"""Forensic extraction is independent of MIME presentation."""

import base64
import email
import json
from email.message import Message

import pytest
from parse_routes import PARSE_ROUTES, parse_route

import mailparser
from mailparser import utils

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
    assert (tmp_path / "part-2.bin").read_bytes() == b"next"
    assert (tmp_path / "part-2_1.bin").read_bytes() == b"abc"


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
    assert item["payload"] == _HEADERS.replace("\r\n", "\n") + "\nabc"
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


@pytest.mark.parametrize("route", PARSE_ROUTES)
@pytest.mark.parametrize(
    "subtype",
    ["calendar", "csv", "vcard", "xml", "javascript", "markdown", "x-example"],
)
def test_other_text_keeps_body_and_file(route, subtype, tmp_path):
    """Retain the decoded body and expose the original file bytes."""
    raw = _mixed(
        f"Content-Type: text/{subtype}; charset=iso-8859-1\r\n"
        "Content-Transfer-Encoding: quoted-printable",
        "caf=E9",
    )
    mail = parse_route(raw, route, tmp_path / "input.eml")
    assert mail.text_plain == ["Hi"]
    assert mail.text_not_managed == ["café"]
    assert mail.body == "Hi\n--- mail_boundary ---\ncafé"
    assert not mail.has_defects
    item, neighbour = mail.attachments
    assert item["filename"] == item["safe_filename"] == "part-2.txt"
    assert item["mail_content_type"] == f"text/{subtype}"
    assert item["content-disposition"] == ""
    assert neighbour["filename"] == "next.txt"
    assert base64.b64decode(item["payload"]) == b"caf\xe9"
    for output in (mail.mail_json, mail.mail_partial_json):
        assert json.loads(output)["attachments"] == mail.attachments
    node = mail.mime_tree[2]
    assert node["roles"] == ["attachment", "body"]
    assert node["attachment"] == 0
    assert node["filename"] is None
    assert node["size"] == 4
    assert mail.mime_tree[3]["attachment"] == 1
    mail.write_attachments(tmp_path)
    assert (tmp_path / "part-2.txt").read_bytes() == b"caf\xe9"
    assert (tmp_path / "next.txt").read_bytes() == b"next"


def test_inline_other_text_charset_recovery(tmp_path):
    """A lossy text view never supplies the bytes for extraction."""
    raw = _mixed(
        "Content-Type: text/CSV; charset=utf-8\r\n"
        "Content-Disposition: (x)\r\n \r\n\tinline\r\n"
        "Content-Transfer-Encoding: base64",
        "Yf9i",
    )
    mail = mailparser.parse_from_bytes(raw.encode())
    assert mail.text_not_managed == ["a\ufffdb"]
    assert mail.has_defects
    assert mail.defects_categories == {"CharsetDecodeDefect"}
    assert mail.mime_tree[2]["content_disposition"] == "inline"
    assert mail.mime_tree[2]["defects"] == ["CharsetDecodeDefect"]
    assert mail.mime_tree[3]["defects"] == []
    mail.write_attachments(tmp_path)
    assert (tmp_path / "part-2.txt").read_bytes() == b"a\xffb"


@pytest.mark.parametrize("subtype", ["plain", "html"])
def test_ordinary_body_has_no_file(subtype):
    """Keep the two ordinary body types out of the attachment list."""
    mail = mailparser.parse_from_string(
        _mixed(f"Content-Type: text/{subtype}")
    )
    assert [a["filename"] for a in mail.attachments] == ["next.txt"]
    assert mail.mime_tree[2]["roles"] == ["body"]
    assert not mail.has_defects


@pytest.mark.parametrize(
    "headers",
    [
        "Content-Disposition: attachment",
        "Content-Disposition: attachment; filename=data.csv",
        "Content-Transfer-Encoding: x-example",
    ],
)
def test_file_only_text_stays_out_of_body(headers):
    """Explicit attachments and unknown encodings stay file-only."""
    mail = mailparser.parse_from_string(
        _mixed(f"Content-Type: text/csv\r\n{headers}")
    )
    assert mail.body == "Hi"
    assert mail.text_not_managed == []
    assert mail.mime_tree[2]["roles"] == ["attachment"]
    assert base64.b64decode(mail.attachments[0]["payload"]) == b"abc"


def test_empty_other_text(tmp_path):
    """Expose an empty file without adding an empty body fragment."""
    raw = _HEADERS + "Content-Type: text/calendar\r\n\r\n"
    mail = mailparser.parse_from_string(raw)
    assert mail.text_not_managed == []
    assert mail.mime_tree[0]["roles"] == ["attachment"]
    assert mail.mime_tree[0]["size"] == 0
    assert not mail.has_defects
    mail.write_attachments(tmp_path)
    assert (tmp_path / "part-0.txt").read_bytes() == b""


@pytest.mark.parametrize("disposition", ["inline", "attachment"])
@pytest.mark.parametrize("route", PARSE_ROUTES)
def test_saved_multipart_is_self_contained(disposition, route, tmp_path):
    """RFC 2046 section 5.1.1: preserve framing around both children."""
    raw = _mixed(
        "Content-Type: multipart/mixed; boundary=i\r\n"
        f"Content-Disposition: {disposition}; filename=bundle.mime",
        "preamble\r\n--i\r\nContent-Type: text/plain\r\n\r\none\r\n"
        "--i\r\nContent-Type: text/plain\r\n\r\ntwo\r\n--i--\r\nepilogue",
    )
    mail = parse_route(raw, route, tmp_path / "input.eml")
    assert not mail.has_defects
    mail.write_attachments(tmp_path)
    data = (tmp_path / "bundle.mime").read_bytes()
    assert (tmp_path / "next.txt").read_bytes() == b"next"
    saved = mailparser.parse_from_bytes(data)
    assert not saved.has_defects
    assert saved.message is not None
    assert saved.message.get_boundary() == "i"
    assert saved.message.preamble == "preamble"
    assert saved.message.epilogue == "epilogue"
    assert saved.text_plain == ["one", "two"]
    assert [n["parent"] for n in saved.mime_tree] == [None, 0, 0]


@pytest.mark.parametrize("second", ["inline", "attachment"])
def test_duplicate_preserves_first_inline_csv(second):
    """A second disposition cannot change the first field's body role."""
    raw = _mixed(
        "Content-Type: text/csv\r\nContent-Disposition: inline\r\n"
        f"Content-Disposition: {second}"
    )
    mail = mailparser.parse_from_string(raw)
    assert mail.text_not_managed == ["abc"]
    assert mail.body == "Hi\n--- mail_boundary ---\nabc"
    assert mail.mime_tree[2]["roles"] == ["attachment", "body"]
    assert mail.mime_tree[2]["content_disposition"] == "inline"
    assert mail.mime_tree[2]["defects"] == ["MimeHeaderDefect"]
    assert mail.mime_tree[3]["defects"] == []
    assert base64.b64decode(mail.attachments[0]["payload"]) == b"abc"
    assert mail.attachments[1]["filename"] == "next.txt"
    (detail,) = mail.defects[0]["mime-headers"]
    assert f"duplicate-content-disposition; raw={second!r}" in detail


@pytest.mark.parametrize("media", ["text/csv", "application/octet-stream"])
@pytest.mark.parametrize("encoding", [None, "base64", "quoted-printable"])
def test_caller_unset_payload(media, encoding, tmp_path):
    """An unset caller leaf is empty and the caller retains None."""
    part = Message()
    part["Content-Type"] = media
    if encoding:
        part["Content-Transfer-Encoding"] = encoding
    mail = mailparser.MailParser(part)
    assert not mail.has_defects
    (item,) = mail.attachments
    assert item["payload"] == ""
    assert mail.mime_tree[0]["size"] == 0
    assert mail.mime_tree[0]["roles"] == ["attachment"]
    assert not mail.body
    mail.write_attachments(tmp_path)
    assert (tmp_path / item["filename"]).read_bytes() == b""
    assert part.get_payload() is None
    assert part.defects == []


def test_disposition_scan_follows_header_edits(monkeypatch):
    """The first field is shared across the part and metadata views."""
    original = 'inline (info); filename="note(1).txt"'
    changed = "attachment (new); filename=copy.txt"
    scan = utils._parameter_comments
    calls = []

    def counted(value):
        if value in (original, changed):
            calls.append(value)
        return scan(value)

    monkeypatch.setattr(utils, "_parameter_comments", counted)
    raw = _HEADERS + f"Content-Disposition: {original}\r\n\r\nnote"
    mail = mailparser.parse_from_string(raw)
    assert mail.mime_tree[0]["content_disposition"] == "inline"
    assert mail.message is not None
    assert mail.message.get_filename() == "note(1).txt"
    assert calls == [original]
    mail.message.replace_header("Content-Disposition", changed)
    mail.parse()
    assert mail.mime_tree[0]["content_disposition"] == "attachment"
    assert mail.attachments[0]["filename"] == "copy.txt"
    assert mail.body == ""
    assert calls == [original, changed]


@pytest.mark.parametrize("route", PARSE_ROUTES)
@pytest.mark.parametrize(
    "kind", ["message/rfc822", "multipart/mixed", "multipart/html"]
)
def test_attached_container_uses_content_id(kind, route, tmp_path):
    """Keep the 4.x fallback without declaring a MIME filename."""
    if kind == "message/rfc822":
        media = kind
        payload = _HEADERS + "\r\ninner"
    else:
        media = kind + "; boundary=q"
        payload = "--q\r\nContent-Type: text/plain\r\n\r\ninner\r\n--q--"
    cid = "<file@sender.example>"
    raw = _mixed(
        f"Content-Type: {media}\r\nContent-ID: {cid}\r\n"
        "Content-Disposition: attachment",
        payload,
    )
    mail = parse_route(raw, route, tmp_path / "input.eml")
    item, other = mail.attachments
    assert item["filename"] == item["content-id"] == cid
    assert mail.mime_tree[2]["filename"] is None
    assert not mail.has_defects
    assert other["filename"] == "next.txt"
    mail.write_attachments(tmp_path)
    assert (tmp_path / utils._disk_filename(cid)).read_bytes() == (
        item["payload"].encode()
    )


def test_container_content_id_alone_does_not_create_file():
    """Only choose a fallback once the container qualifies as a file."""
    raw = _mixed(
        "Content-Type: message/rfc822\r\nContent-ID: <note@sender.example>",
        _HEADERS + "\r\ninner",
    )
    mail = mailparser.parse_from_string(raw)
    assert [a["filename"] for a in mail.attachments] == ["next.txt"]
    assert mail.mime_tree[2]["roles"] == ["container"]
    assert not mail.has_defects


def test_unusable_container_content_id_preserves_file(tmp_path):
    """Report a missing basename and retain the original Content-ID."""
    raw = _mixed(
        "Content-Type: message/rfc822\r\nContent-ID: /\r\n"
        "Content-Disposition: attachment",
        _HEADERS + "\r\ninner",
    )
    mail = mailparser.parse_from_string(raw)
    item, other = mail.attachments
    assert item["content-id"] == "/"
    assert item["filename"].endswith(".txt")
    assert mail.has_defects
    assert "unusable-content-id-filename" in str(mail.defects)
    assert mail.mime_tree[2]["defects"] == ["MimeHeaderDefect"]
    assert mail.mime_tree[4]["defects"] == []
    mail.write_attachments(tmp_path)
    assert (tmp_path / item["filename"]).read_bytes().endswith(b"inner")
    assert (tmp_path / other["filename"]).read_bytes() == b"next"


def test_declared_name_wins_over_same_content_id(tmp_path):
    """Keep fallback metadata and reserve the declared filename."""
    cid = "<note@sender.example>"
    raw = _mixed(
        "Content-Type: message/rfc822\r\nContent-Disposition: attachment"
        f"\r\nContent-ID: {cid}",
        _HEADERS + "\r\ninner",
    ).replace("filename=next.txt", f'filename="folder/{cid}"')
    mail = mailparser.parse_from_string(raw)
    for _ in range(2):
        assert [a["filename"] for a in mail.attachments] == [
            cid,
            f"folder/{cid}",
        ]
        assert mail.mime_tree[2]["filename"] is None
        assert mail.mime_tree[4]["filename"] == f"folder/{cid}"
        assert not mail.has_defects
        mail.write_attachments(tmp_path)
        assert (tmp_path / utils._disk_filename(cid)).read_bytes() == b"next"
        assert len(list(tmp_path.iterdir())) == 2
        mail.parse()
