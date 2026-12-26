"""Preserve the multipart contract across public input routes."""

import base64
import email
import json
import subprocess
import sys
from copy import deepcopy

import pytest
from parse_routes import PARSE_ROUTES, parse_route

import mailparser

_MESSAGE = (
    b"From: Alice <alice@example.org>\r\n"
    b"To: bob@example.org\r\n"
    b"Date: Thu, 01 Oct 2026 12:00:00 +0000\r\n"
    b"X-Note: one\r\n"
    b"Subject: Test\r\n message\r\n"
    b"X-Note: two\r\n"
    b"MIME-Version: 1.0\r\n"
    b"Content-Type: multipart/mixed; boundary=b\r\n\r\n"
    b"--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
    b"--b\r\nContent-Type: application/octet-stream\r\n"
    b"Content-Disposition: attachment; filename=sample.bin\r\n"
    b"Content-Transfer-Encoding: base64\r\n\r\nAP8NCg==\r\n--b--\r\n"
)


def _stored(message):
    """Read ordered fields and encoded leaf bytes without flattening."""
    return [
        (
            list(part.raw_items()),
            None
            if part.is_multipart()
            else part.get_payload().encode("ascii"),
        )
        for part in message.walk()
    ]


def _views(mail):
    """Take independent snapshots so later changes cannot alias them."""
    return {
        "mail": json.loads(mail.mail_json),
        "partial": json.loads(mail.mail_partial_json),
        "headers": json.loads(mail.headers_json),
        "subject_raw": json.loads(mail.subject_raw),
        "mime_tree": json.loads(mail.mime_tree_json),
        "reconstructed": mail.message_as_string,
    }


def _compare(case, actual, expected):
    assert actual.keys() == expected.keys(), case
    for field, value in expected.items():
        if isinstance(value, dict):
            _compare(f"{case}/{field}", actual[field], value)
        else:
            assert actual[field] == value, f"{case}/{field}"


def _routes(raw, path):
    """Read the same message as octets and as UTF-8 text."""
    return {route: parse_route(raw, route, path) for route in PARSE_ROUTES}


def _check_reads(case, mail, expected, original, check=None):
    """Compare each read and check that it leaves the message intact."""
    for stage in ("first", "repeat", "reparse"):
        if stage == "reparse":
            mail.parse()
        _compare(f"{case}/{stage}", _views(mail), expected)
        if check is not None:
            check(mail)
        assert _stored(mail.message) == original, (case, stage)


def test_ordinary_multipart_routes_and_reparse(tmp_path):
    """Lazy reads and a second parse keep caller and wire evidence."""
    path = tmp_path / "message.eml"
    routes = _routes(_MESSAGE, path)
    message = email.message_from_bytes(_MESSAGE)
    original = _stored(message)
    caller = mailparser.MailParser(message)
    caller.parse()
    reference = routes["bytes"]
    assert _stored(reference.message) == original
    expected = _views(reference)
    assert expected["subject_raw"] == ["Test\r\n message"]
    assert expected["mail"]["subject"] == "Test message"
    assert expected["mail"]["x-note"] == ["one", "two"]
    assert "x-note" not in expected["partial"]
    assert expected["mail"]["has_defects"] is False
    tree = expected["mime_tree"]
    assert [node["roles"] for node in tree] == [
        ["container"],
        ["body"],
        ["attachment"],
    ]
    assert all(node["defects"] == [] for node in tree)

    routes["caller"] = caller
    for route, mail in routes.items():
        assert _stored(mail.message) == original, route
        _check_reads(f"ordinary/{route}", mail, expected, original)
    assert caller.message is message
    assert path.read_bytes() == _MESSAGE


def test_cli_and_attachment_bytes(tmp_path):
    """The CLI and API write the decoded octets to separate directories."""
    _check_outputs(mailparser.parse_from_bytes(_MESSAGE), _MESSAGE, tmp_path)


def _check_outputs(mail, raw, tmp_path):
    """Check stdin JSON and both copies of the saved attachment."""
    (attachment,) = mail.attachments
    decoded = base64.b64decode(attachment["payload"], validate=True)
    assert decoded == b"\x00\xff\r\n"
    api, cli = tmp_path / "api", tmp_path / "cli"
    api.mkdir()
    cli.mkdir()
    mail.write_attachments(api)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "mailparser",
            "--stdin",
            "--json",
            "--store-attachments",
            "--attachments-path",
            str(cli),
        ],
        input=raw,
        capture_output=True,
        check=True,
        timeout=10,
    )
    assert json.loads(result.stdout) == json.loads(mail.mail_json)
    for folder in (api, cli):
        (output,) = folder.iterdir()
        assert output.name == "sample.bin"
        assert output.read_bytes() == decoded


@pytest.mark.parametrize("note", ["two", "=?utf-8?b?!!!!?="])
def test_combined_multipart_views(note, tmp_path):
    """A damaged second X-Note stays local to the root and occurrence."""
    declaration = "(note) multipart/mixed; boundary=b"
    raw = (
        _MESSAGE.replace(b"multipart/mixed; boundary=b", declaration.encode())
        .replace(b"Test\r\n message", b"Caf\xc3\xa9")
        .replace(b"+0000", b"+0545")
        .replace(b"X-Note: two", f"X-Note: {note}".encode())
    )
    diagnostics = []
    if note != "two":
        diagnostics.append(
            {
                "reason": "invalid-encoded-word",
                "header": "x-note",
                "occurrence": 1,
                "part": 0,
                "raw": note,
                "recovered": True,
            }
        )
    path = tmp_path / "combined.eml"
    routes = _routes(raw, path)
    reference = routes["bytes"]
    assert reference.text_plain == ["hello"]
    stored = _stored(reference.message)
    expected = _views(reference)
    assert _stored(reference.message) == stored
    assert expected["headers"]["Subject"] == "Café"
    assert expected["subject_raw"] == ["Café"]
    assert expected["mail"]["x-note"] == ["one", note]
    for data in (expected["mail"], expected["partial"]):
        assert data["body"] == "hello"
        assert data["subject"] == "Café"
        assert data["date"] == "2026-10-01T06:15:00+00:00"
        assert data["timezone"] == "+5.8"
        assert data["attachments"] == reference.attachments
        assert data["has_defects"] is bool(diagnostics)
        assert data.get("header_decoding_defects", []) == diagnostics
    tree = expected["mime_tree"]
    assert tree[0]["content_type_raw"] == declaration
    assert tree[0]["content_type"] == "multipart/mixed"
    assert [(n["parent"], n["roles"], n["attachment"]) for n in tree] == [
        (None, ["container"], None),
        (0, ["body"], None),
        (0, ["attachment"], 0),
    ]
    root_defects = ["HeaderDecodeDefect"] if diagnostics else []
    assert [n["defects"] for n in tree] == [root_defects, [], []]

    def check_combined(mail):
        assert mail.text_plain == ["hello"]
        assert mail.subject == "Café"
        assert mailparser.get_header(mail.message, "Subject") == "Café"
        assert mailparser.get_timezone_offset_minutes(mail) == 345
        assert mail.header_decoding_defects == diagnostics

    for route, mail in routes.items():
        original = _stored(mail.message)
        assert [leaf for _, leaf in original] == [None, b"hello", b"AP8NCg=="]
        fields = b"\r\n".join(
            f"{name}: {value}".encode("utf-8", "surrogateescape")
            for name, value in original[0][0]
        )
        assert fields == raw.partition(b"\r\n\r\n")[0]
        # Only the bytes routes carry escapes in reconstructed text.
        views = dict(expected, reconstructed=mail.message_as_string)
        _check_reads(
            f"combined/{route}", mail, views, original, check_combined
        )
    _check_outputs(reference, raw, tmp_path)
    assert _stored(reference.message) == stored
    assert path.read_bytes() == raw


@pytest.mark.parametrize("field", ["mail/subject", "mime_tree"])
def test_comparison_identifies_changes(field):
    """Flag a changed Subject and a removed attachment in local copies."""
    expected = _views(mailparser.parse_from_bytes(_MESSAGE))
    changed = deepcopy(expected)
    if field == "mail/subject":
        changed["mail"]["subject"] = "changed"
    else:
        changed[field].pop()
    with pytest.raises(AssertionError, match=f"ordinary/bytes/{field}"):
        _compare("ordinary/bytes", changed, expected)
