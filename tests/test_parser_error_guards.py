"""Unexpected failures stay inside ``MailParserError`` and inside one unit.

The outer net turns any exception that is not part of the documented
hierarchy into ``MailParserUnexpectedError``; the inner net confines a
failure to one header occurrence, Received hop or MIME part, records it
in ``parser_error_defects`` and leaves the neighbours intact.

RFC 5322 section 5 (security considerations): a message the parser
cannot interpret must stay visible, never silently dropped.
"""

import email
import json
import logging
from pathlib import Path

import pytest

import mailparser
from mailparser import core, utils
from mailparser.core import MailParser
from mailparser.exceptions import (
    MailParserError,
    MailParserRecursionError,
    MailParserUnexpectedError,
)
from mailparser.structure import render_structure

MARKER = "poison"

RAW = (
    "From: poison@x.example\r\n"
    "To: bob@y.example\r\n"
    "Date: Mon, 1 Jan 2024 10:00:00 +0000\r\n"
    "Received: from a.example (a.example [192.0.2.1]) by mx.example "
    "with ESMTP; Mon, 1 Jan 2024 10:00:00 +0000\r\n"
    "Received: from b.example (b.example [192.0.2.2]) by a.example "
    "with ESMTP; Mon, 1 Jan 2024 09:00:00 +0000\r\n"
    "Subject: hello\r\n"
    "X-Other: fine\r\n"
    "\r\n"
    "body\r\n"
)

MULTIPART = (
    "From: alice@x.example\r\n"
    "Content-Type: multipart/mixed; boundary=BND\r\n"
    "\r\n"
    "--BND\r\n"
    "Content-Type: text/plain\r\n"
    "\r\n"
    "first text\r\n"
    "--BND\r\n"
    "Content-Type: text/plain\r\n"
    "\r\n"
    "poison text\r\n"
    "--BND\r\n"
    "Content-Type: text/html\r\n"
    "\r\n"
    "<p>last</p>\r\n"
    "--BND\r\n"
    "Content-Type: application/octet-stream; name=poison.bin\r\n"
    "Content-Disposition: attachment; filename=poison.bin\r\n"
    "\r\n"
    "data\r\n"
    "--BND\r\n"
    "Content-Type: application/octet-stream; name=good.bin\r\n"
    "Content-Disposition: attachment; filename=good.bin\r\n"
    "\r\n"
    "data\r\n"
    "--BND--\r\n"
)


def failing(original, marker=MARKER, error=None):
    """Wrap a helper so that it raises when its first argument has marker."""

    def wrapper(value, *args, **kwargs):
        if marker in str(value):
            raise error or ZeroDivisionError("boom")
        return original(value, *args, **kwargs)

    return wrapper


def defect(unit, **fields):
    """Return the full defect dict of a failed unit."""
    base = {
        "reason": "unexpected-parser-error",
        "unit": unit,
        "header": None,
        "occurrence": None,
        "part": None,
        "raw": "",
        "truncated": False,
        "recovered": False,
        "exception": "ZeroDivisionError",
        "detail": "boom",
    }
    base.update(fields)
    return base


def assert_reported(mail, entries, summaries):
    """Check every place a recorded failure must show up."""
    assert mail.parser_error_defects == entries
    assert mail.has_defects is True
    assert "ParserErrorDefect" in mail.defects_categories
    assert {"parser-errors": summaries} in mail.defects
    for output in (mail.mail, json.loads(mail.mail_json)):
        assert output["parser_error_defects"] == entries
        assert output["has_defects"] is True
        assert "ParserErrorDefect" in output["defects_categories"]
    partial = json.loads(mail.mail_partial_json)
    assert partial["parser_error_defects"] == entries
    assert json.loads(mail.parser_error_defects_json) == entries


class TestInnerNet:
    def test_address_header(self, monkeypatch):
        monkeypatch.setattr(core, "get_addresses", failing(core.get_addresses))
        mail = mailparser.parse_from_string(RAW)
        assert mail.from_ == []
        assert mail.to == [("", "bob@y.example")]
        assert mail.subject == "hello"
        assert_reported(
            mail,
            [
                defect(
                    "address-header",
                    header="from",
                    occurrence=0,
                    raw="poison@x.example",
                )
            ],
            ["ParserErrorDefect: address-header from[0]: ZeroDivisionError"],
        )

    def test_address_second_occurrence_keeps_the_first(self, monkeypatch):
        monkeypatch.setattr(core, "get_addresses", failing(core.get_addresses))
        mail = mailparser.parse_from_string(
            "To: bob@y.example\r\nTo: poison@z.example\r\n\r\n"
        )
        assert mail.to == [("", "bob@y.example")]
        assert [d["occurrence"] for d in mail.parser_error_defects] == [1]

    def test_first_date(self, monkeypatch):
        monkeypatch.setattr(
            core, "parse_mail_date", failing(core.parse_mail_date, "10:00")
        )
        mail = mailparser.parse_from_string(RAW)
        assert mail.date is None
        assert mail.timezone == 0
        assert mail.from_ == [("", "poison@x.example")]
        assert_reported(
            mail,
            [
                defect(
                    "date-header",
                    header="date",
                    occurrence=0,
                    raw="Mon, 1 Jan 2024 10:00:00 +0000",
                )
            ],
            ["ParserErrorDefect: date-header date[0]: ZeroDivisionError"],
        )

    def test_other_date_occurrences_are_unaffected(self, monkeypatch):
        monkeypatch.setattr(
            core, "parse_mail_date", failing(core.parse_mail_date, "11:00")
        )
        mail = mailparser.parse_from_string(
            "Date: Mon, 1 Jan 2024 10:00:00 +0000\r\n"
            "Resent-Date: Mon, 1 Jan 2024 11:00:00 +0000\r\n\r\n"
        )
        assert mail.date is not None
        assert mail.date.isoformat() == "2024-01-01T10:00:00+00:00"
        assert [d["header"] for d in mail.parser_error_defects] == [
            "resent-date"
        ]

    def test_received_hop(self, monkeypatch):
        monkeypatch.setattr(
            utils, "parse_received", failing(utils.parse_received, "b.example")
        )
        mail = mailparser.parse_from_string(RAW)
        first, second = mail.received
        assert first["hop"] == 1
        assert first["raw"].startswith("from b.example")
        assert set(first) <= {"raw", "hop", "delay"}
        assert second["hop"] == 2
        assert second["from"].startswith("a.example")
        assert second["by"] == "mx.example"
        entries = mail.parser_error_defects
        assert len(entries) == 1
        assert entries[0]["unit"] == "received-header"
        assert entries[0]["header"] == "received"
        assert entries[0]["occurrence"] == 1
        assert entries[0]["raw"].lstrip().startswith("from b.example")
        assert_reported(
            mail,
            entries,
            [
                "ParserErrorDefect: received-header received[1]: "
                "ZeroDivisionError"
            ],
        )

    def test_header_decoding(self, monkeypatch):
        monkeypatch.setattr(
            core,
            "decode_header_part",
            failing(core.decode_header_part, "=?utf-8?q?poison"),
        )
        mail = mailparser.parse_from_string(
            "Subject: =?utf-8?q?poison?= x\r\nX-Other: fine\r\n\r\nbody"
        )
        assert mail.subject == "=?utf-8?q?poison?= x"
        assert mail.headers["X-Other"] == "fine"
        assert mail.mail["subject"] == "=?utf-8?q?poison?= x"
        assert_reported(
            mail,
            [
                defect(
                    "header-decoding",
                    header="subject",
                    occurrence=0,
                    part=0,
                    raw="=?utf-8?q?poison?= x",
                )
            ],
            [
                "ParserErrorDefect: header-decoding part 0, subject[0]: "
                "ZeroDivisionError"
            ],
        )

    def test_header_decoding_keeps_non_utf8_octets_visible(self, monkeypatch):
        monkeypatch.setattr(
            core, "decode_header_part", failing(core.decode_header_part)
        )
        mail = mailparser.parse_from_bytes(
            b"X-Poison: poison caf\xe9 \xc3\xa9\r\nX-Other: fine\r\n\r\nbody"
        )
        assert mail.headers["X-Poison"] == "poison caf\\xe9 é"
        mail.mail_json.encode("utf-8")
        json.loads(mail.mail_json)["parser_error_defects"][0]["raw"].encode(
            "utf-8"
        )

    def test_text_part(self, monkeypatch):
        original = MailParser._decode_body_payload

        def wrapper(self, part, payload, charset, part_index):
            if MARKER.encode() in payload:
                raise ZeroDivisionError("boom")
            return original(self, part, payload, charset, part_index)

        monkeypatch.setattr(MailParser, "_decode_body_payload", wrapper)
        mail = mailparser.parse_from_string(MULTIPART)
        assert mail.text_plain == ["first text"]
        assert mail.text_html == ["<p>last</p>"]
        assert [a["filename"] for a in mail.attachments] == [
            "poison.bin",
            "good.bin",
        ]
        entries = mail.parser_error_defects
        assert entries == [defect("mime-part", part=2, raw="text/plain")]
        tree = mail.mime_tree
        assert len(tree) == 6
        assert tree[2]["defects"] == ["ParserErrorDefect"]
        assert tree[1]["defects"] == []
        assert tree[3]["defects"] == []
        assert_reported(
            mail,
            entries,
            ["ParserErrorDefect: mime-part part 2: ZeroDivisionError"],
        )

    def test_attachment_part(self, monkeypatch):
        monkeypatch.setattr(
            core,
            "_safe_attachment_filename",
            failing(core._safe_attachment_filename),
        )
        mail = mailparser.parse_from_string(MULTIPART)
        assert [a["filename"] for a in mail.attachments] == ["good.bin"]
        assert mail.text_plain == ["first text", "poison text"]
        assert mail.text_html == ["<p>last</p>"]
        entries = mail.parser_error_defects
        assert [(d["unit"], d["part"]) for d in entries] == [("mime-part", 4)]
        assert entries[0]["raw"] == (
            "application/octet-stream; name=poison.bin\n"
            "Content-Disposition: attachment; filename=poison.bin"
        )
        tree = mail.mime_tree
        assert tree[4]["attachment"] is None
        assert tree[4]["roles"] == []
        assert tree[4]["defects"] == ["ParserErrorDefect"]
        assert tree[5]["attachment"] == 0

    def test_named_inline_text_leaves_nothing_behind(self, monkeypatch):
        def explode(self, part, payload, charset, part_index):
            raise ZeroDivisionError("boom")

        monkeypatch.setattr(MailParser, "_decode_body_payload", explode)
        mail = mailparser.parse_from_string(
            "Content-Type: text/plain; name=n.txt\r\n"
            "Content-Disposition: inline; filename=n.txt\r\n\r\ntext"
        )
        assert mail.parser_error_defects[0]["part"] == 0
        assert mail.attachments == []
        assert mail.text_plain == []
        assert mail.mime_tree[0]["roles"] == []
        assert mail.mime_tree[0]["attachment"] is None

    def test_truncation_is_bounded_and_stated(self, monkeypatch):
        error = ZeroDivisionError("d" * 500)
        monkeypatch.setattr(
            core, "get_addresses", failing(core.get_addresses, "p", error)
        )
        mail = mailparser.parse_from_string(
            "From: " + "p" * 5000 + "@x.example\r\n\r\n"
        )
        (entry,) = mail.parser_error_defects
        assert entry["truncated"] is True
        assert len(entry["raw"]) == utils.PARSER_ERROR_RAW_LIMIT
        assert len(entry["detail"]) == utils.PARSER_ERROR_DETAIL_LIMIT

    def test_surrogates_in_raw_stay_serializable(self, monkeypatch):
        monkeypatch.setattr(
            core, "get_addresses", failing(core.get_addresses, "p")
        )
        mail = mailparser.parse_from_string("From: p\udcff\ud800@x\r\n\r\n")
        mail.mail_json.encode("utf-8")
        assert mail.parser_error_defects[0]["raw"] == "p\\udcff\\ud800@x"

    @pytest.mark.parametrize("error", [MailParserError("x"), MemoryError("x")])
    @pytest.mark.parametrize(
        "helper",
        [
            (core, "get_addresses"),
            (core, "parse_mail_date"),
            (utils, "parse_received"),
            (core, "decode_header_part"),
        ],
    )
    def test_pass_through_errors_in_a_unit(self, monkeypatch, helper, error):
        module, name = helper
        original = getattr(module, name)
        monkeypatch.setattr(module, name, failing(original, "", error))
        with pytest.raises(type(error)) as caught:
            mailparser.parse_from_string(RAW)
        assert caught.value is error

    def test_recursion_error_in_a_unit_keeps_its_mapping(self, monkeypatch):
        monkeypatch.setattr(
            core,
            "get_addresses",
            failing(core.get_addresses, "", RecursionError()),
        )
        with pytest.raises(MailParserRecursionError):
            mailparser.parse_from_string(RAW)

    def test_pass_through_in_a_mime_part(self, monkeypatch):
        def refuse(*args, **kwargs):
            raise MailParserError("budget")

        monkeypatch.setattr(MailParser, "_decode_body_payload", refuse)
        with pytest.raises(MailParserError, match="budget"):
            mailparser.parse_from_string(MULTIPART)

    def test_base_exceptions_are_never_caught(self, monkeypatch):
        monkeypatch.setattr(
            core,
            "get_addresses",
            failing(core.get_addresses, "", KeyboardInterrupt()),
        )
        with pytest.raises(KeyboardInterrupt):
            mailparser.parse_from_string(RAW)

    def test_guard_without_sink_propagates(self):
        with pytest.raises(ZeroDivisionError):
            with utils.UnitGuard("x", None):
                raise ZeroDivisionError

    def test_traceback_is_logged_without_the_raw_value(
        self, monkeypatch, caplog
    ):
        monkeypatch.setattr(core, "get_addresses", failing(core.get_addresses))
        with caplog.at_level(logging.ERROR, logger="mailparser.utils"):
            mailparser.parse_from_string(RAW)
        (record,) = caplog.records
        assert "address-header" in record.getMessage()
        assert "poison@x.example" not in record.getMessage()
        assert record.exc_info[0] is ZeroDivisionError

    def test_clean_message_has_no_parser_error(self):
        mail = mailparser.parse_from_string(RAW)
        assert mail.parser_error_defects == []
        assert "parser_error_defects" not in mail.mail
        assert "ParserErrorDefect" not in mail.defects_categories

    def test_reparse_clears_the_defects(self, monkeypatch):
        with monkeypatch.context() as patched:
            patched.setattr(core, "get_addresses", failing(core.get_addresses))
            mail = mailparser.parse_from_string(RAW)
            assert mail.parser_error_defects
        mail.parse()
        assert mail.parser_error_defects == []
        assert mail.from_ == [("", "poison@x.example")]

    def test_wire_header_cannot_shadow_the_defects(self):
        mail = mailparser.parse_from_string(
            "Parser_Error_Defects: x\r\nSubject: s\r\n\r\n"
        )
        assert "parser_error_defects" not in mail.mail
        assert mail.headers["Parser_Error_Defects"] == "x"


class TestOuterNet:
    def test_parse_failure(self, monkeypatch):
        def explode(self):
            raise ZeroDivisionError("boom")

        monkeypatch.setattr(MailParser, "parse", explode)
        with pytest.raises(MailParserUnexpectedError) as caught:
            mailparser.parse_from_string(RAW)
        assert isinstance(caught.value, MailParserError)
        assert isinstance(caught.value.__cause__, ZeroDivisionError)
        assert "ZeroDivisionError" in str(caught.value)
        assert "boom" in str(caught.value)
        assert "Traceback" not in str(caught.value)

    def test_message_builder_failure(self, monkeypatch):
        def explode(*args, **kwargs):
            raise KeyError("x")

        monkeypatch.setattr(core.email, "message_from_string", explode)
        with pytest.raises(MailParserUnexpectedError) as caught:
            mailparser.parse_from_string(RAW)
        assert isinstance(caught.value.__cause__, KeyError)

    def test_message_is_bounded(self, monkeypatch):
        def explode(self):
            raise ZeroDivisionError("d" * 5000)

        monkeypatch.setattr(MailParser, "parse", explode)
        with pytest.raises(MailParserUnexpectedError) as caught:
            mailparser.parse_from_string(RAW)
        assert len(str(caught.value)) < 300

    @pytest.mark.parametrize("error", [MailParserError("x"), MemoryError("x")])
    def test_pass_through(self, monkeypatch, error):
        def explode(self):
            raise error

        monkeypatch.setattr(MailParser, "parse", explode)
        with pytest.raises(type(error)) as caught:
            mailparser.parse_from_string(RAW)
        assert caught.value is error

    def test_recursion_error_keeps_its_mapping(self, monkeypatch):
        def explode(self):
            raise RecursionError

        monkeypatch.setattr(MailParser, "parse", explode)
        with pytest.raises(MailParserRecursionError):
            mailparser.parse_from_string(RAW)

    @pytest.mark.parametrize(
        "name",
        ["mime_tree", "mime_tree_json"],
    )
    def test_lazy_mime_tree(self, monkeypatch, name):
        def explode(self):
            raise ZeroDivisionError("boom")

        mail = mailparser.parse_from_string(RAW)
        monkeypatch.setattr(MailParser, "_build_mime_tree", explode)
        with pytest.raises(MailParserUnexpectedError) as caught:
            getattr(mail, name)
        assert isinstance(caught.value.__cause__, ZeroDivisionError)
        assert "ZeroDivisionError" in str(caught.value)

    def test_message_as_string(self, monkeypatch):
        mail = mailparser.parse_from_string(RAW)
        monkeypatch.setattr(
            core, "as_string_safe", failing(core.as_string_safe, "")
        )
        with pytest.raises(MailParserUnexpectedError):
            mail.message_as_string

    def test_message_as_string_keeps_recursion_mapping(self, monkeypatch):
        mail = mailparser.parse_from_string(RAW)
        monkeypatch.setattr(
            core,
            "as_string_safe",
            failing(core.as_string_safe, "", RecursionError()),
        )
        with pytest.raises(MailParserRecursionError):
            mail.message_as_string

    @pytest.mark.parametrize(
        "name, broken",
        [
            ("mail", "_mail"),
            ("mail_json", "_mail"),
            ("mail_partial", "_mail_partial"),
            ("mail_partial_json", "_mail_partial"),
            ("received", "_received"),
            ("received_json", "_received"),
            ("attachments", "_attachments"),
            ("body", "_text_plain"),
            ("text_plain", "_text_plain"),
            ("text_html", "_text_html"),
            ("text_not_managed", "_text_not_managed"),
        ],
    )
    def test_computed_properties(self, name, broken):
        mail = mailparser.parse_from_string(RAW)
        delattr(mail, broken)
        with pytest.raises(MailParserUnexpectedError) as caught:
            getattr(mail, name)
        assert isinstance(caught.value.__cause__, AttributeError)

    @pytest.mark.parametrize("name", ["headers", "headers_json"])
    def test_headers(self, monkeypatch, name):
        mail = mailparser.parse_from_string(RAW)

        def explode(self, name):
            raise ZeroDivisionError("boom")

        monkeypatch.setattr(MailParser, "_header_value", explode)
        with pytest.raises(MailParserUnexpectedError) as caught:
            getattr(mail, name)
        assert isinstance(caught.value.__cause__, ZeroDivisionError)

    def test_received_raw(self, monkeypatch):
        mail = mailparser.parse_from_string(RAW)
        monkeypatch.setattr(
            core, "decode_header_part", failing(core.decode_header_part, "")
        )
        with pytest.raises(MailParserUnexpectedError):
            mail.received_raw

    def test_dynamic_header_access(self, monkeypatch):
        mail = mailparser.parse_from_string(RAW)

        def explode(self, name):
            raise ZeroDivisionError("boom")

        monkeypatch.setattr(MailParser, "_header_value", explode)
        for name in ("subject", "subject_json", "x_other"):
            with pytest.raises(MailParserUnexpectedError) as caught:
                getattr(mail, name)
            assert isinstance(caught.value.__cause__, ZeroDivisionError)

    def test_dynamic_raw_access(self, monkeypatch):
        mail = mailparser.parse_from_string(RAW)
        monkeypatch.setattr(
            core, "literal_text", failing(core.literal_text, "hello", KeyError)
        )
        with pytest.raises(MailParserUnexpectedError) as caught:
            mail.subject_raw
        assert isinstance(caught.value.__cause__, KeyError)

    def test_missing_attribute_semantics(self):
        mail = mailparser.parse_from_string(RAW)
        assert not hasattr(mail, "_no_such_attribute")
        with pytest.raises(AttributeError, match="has no attribute"):
            mail._no_such_attribute
        # An absent header reads as empty, as before.
        assert mail.no_such_header_xyz == ""

    def test_get_server_ipaddress(self, monkeypatch):
        mail = mailparser.parse_from_string(RAW)

        def explode(self, header):
            raise ZeroDivisionError("boom")

        monkeypatch.setattr(MailParser, "_sender_ip_candidates", explode)
        with pytest.raises(MailParserUnexpectedError):
            mail.get_server_ipaddress("mx.example")

    def test_write_attachments_contract_is_unchanged(self, tmp_path):
        mail = mailparser.parse_from_string(MULTIPART)
        mail.write_attachments(str(tmp_path))
        assert sorted(p.name for p in tmp_path.iterdir()) == [
            "good.bin",
            "poison.bin",
        ]

    def test_cli_exits_non_zero_without_traceback_on_stdout(
        self, monkeypatch, tmp_path, capsys, caplog
    ):
        import mailparser.__main__ as cli

        def explode(self):
            raise ZeroDivisionError("boom")

        path = tmp_path / "m.eml"
        path.write_text(RAW)
        monkeypatch.setattr(MailParser, "parse", explode)
        monkeypatch.setattr(
            "sys.argv", ["mail-parser", "--file", str(path), "--json"]
        )
        # Keep the CLI's temporary stderr handler inside this test.
        monkeypatch.setattr(cli.log, "handlers", cli.log.handlers.copy())
        monkeypatch.setattr(cli.log, "level", cli.log.level)
        with caplog.at_level(logging.ERROR):
            with pytest.raises(SystemExit) as caught:
                cli.main()
        assert caught.value.code == 1
        assert capsys.readouterr().out == ""
        assert any(
            "Unexpected ZeroDivisionError" in r.getMessage()
            for r in caplog.records
        )


@pytest.mark.parametrize(
    "path", sorted(Path(__file__).with_name("mails").iterdir()), ids=str
)
def test_no_unit_fails_on_the_corpus(path):
    raw = path.read_bytes()
    if path.name == "mail_outlook_1":
        mail = mailparser.parse_from_file(path)
    else:
        mail = mailparser.parse_from_bytes(raw)
    assert mail.parser_error_defects == []
    assert "ParserErrorDefect" not in mail.defects_categories


def test_defect_key_with_a_lone_surrogate_encodes():
    """Oracle finding: the content type named a defect and kept a surrogate."""
    mail = mailparser.parse_from_string(
        "Content-Type: multipart/\ud800mixed; boundary=b\r\n\r\n"
        "--b\r\nContent-Type: text/plain\r\n\r\nx\r\n"
    )
    mail.mail_json.encode("utf-8")
    assert any(
        key == "multipart/\\ud800mixed"
        for entry in mail.defects
        for key in entry
    )


@pytest.mark.parametrize(
    "raw",
    [
        "Content-Type: text/plain\ud800; charset=utf-8\r\n"
        "Content-Transfer-Encoding: 8bit\r\n\r\n\udcff\udcfe bad\r\n",
        "Content-Type: application/x\ud800; name=a.bin\r\n"
        "Content-Disposition: attachment; filename=a.txt\r\n\r\n"
        "\ud801 text\r\n",
    ],
)
def test_every_defect_key_encodes(raw):
    mailparser.parse_from_string(raw).mail_json.encode("utf-8")


def test_bounds_hold_after_surrogates_are_made_visible(monkeypatch):
    error = ZeroDivisionError("\ud800" * 500)
    monkeypatch.setattr(
        core, "get_addresses", failing(core.get_addresses, "p", error)
    )
    mail = mailparser.parse_from_string(
        "From: p" + "\ud800" * 2000 + "\r\n\r\n"
    )
    (entry,) = mail.parser_error_defects
    assert len(entry["raw"]) <= utils.PARSER_ERROR_RAW_LIMIT
    assert len(entry["detail"]) <= utils.PARSER_ERROR_DETAIL_LIMIT


def test_outer_message_encodes_as_utf8(monkeypatch):
    def explode(self):
        raise ValueError("\ud800x")

    monkeypatch.setattr(MailParser, "parse", explode)
    with pytest.raises(MailParserUnexpectedError) as caught:
        mailparser.parse_from_string(RAW)
    str(caught.value).encode("utf-8")


def test_illegal_uuencode_body_is_returned_as_written():
    """Oracle finding: ``uu.decode()`` raised ``binascii.Error`` on 3.10."""
    mail = mailparser.parse_from_string(
        "Content-Type: application/zip; name=a.zip\r\n"
        "Content-Disposition: attachment; filename=a.zip\r\n"
        "Content-Transfer-Encoding: x-uuencode\r\n\r\n"
        "begin 644 a\r\n\x01\x02\x03 bad\r\nend\r\n"
    )
    assert mail.parser_error_defects == []
    assert len(mail.attachments) == 1


class TestEnclosingWalk:
    """A failed container part must not desynchronise the boundary walk."""

    NESTED = (
        "From: a@x.example\r\n"
        'Content-Type: multipart/mixed; boundary="a"\r\n\r\n'
        "--a\r\nContent-Type: text/plain\r\n\r\nouter\r\n"
        '--a\r\nContent-Type: multipart/mixed; boundary="a--"\r\n\r\n'
        "--a--\r\nContent-Type: text/plain\r\n\r\ninner\r\n--a----\r\n"
        "--a--\r\n"
    )
    CLASH = (
        "MimeHeaderDefect: part 2, invalid-boundary-parameter: matches "
        "the delimiter of part 0; raw='a--'"
    )

    @staticmethod
    def _mime_headers(mail):
        return [t for d in mail.defects for t in d.get("mime-headers", [])]

    @pytest.mark.parametrize("failed", [0, 2])
    def test_clash_survives_a_failed_container(self, monkeypatch, failed):
        original = MailParser._decode_part_headers

        def wrapper(self, part, index):
            if index == failed:
                raise ZeroDivisionError("boom")
            return original(self, part, index)

        reference = mailparser.parse_from_string(self.NESTED)
        assert self.CLASH in self._mime_headers(reference)
        monkeypatch.setattr(MailParser, "_decode_part_headers", wrapper)
        mail = mailparser.parse_from_string(self.NESTED)
        assert [d["part"] for d in mail.parser_error_defects] == [failed]
        if failed == 0:
            # The clash is reported on part 2, which parses.
            assert self.CLASH in self._mime_headers(mail)
        assert mail.text_plain == reference.text_plain[: len(mail.text_plain)]


class TestEpilogueRecovery:
    """The recovery of a part hidden in the epilogue is one unit."""

    RAW = (
        "From: a@b.example\n"
        "Content-Type: multipart/mixed; boundary=A\n\n"
        "--A\nContent-Type: text/plain\n\nvisible\n"
        "--A\nContent-Type: multipart/alternative; boundary=B\n\n"
        "x\n--A--\n"
        "--A\nContent-Type: application/octet-stream\n"
        'Content-Disposition: attachment; filename="hidden.bin"\n\n'
        "payload\n--A--\n"
    )

    @staticmethod
    def _failing(monkeypatch, error):
        """Inject a failure while reading the selected entity."""

        def fail(*_):
            raise error

        monkeypatch.setattr(core.EpilogueFeedParser, "feed", fail)

    def test_recovery_still_finds_the_hidden_part(self):
        mail = mailparser.parse_from_string(self.RAW)
        assert [a["filename"] for a in mail.attachments] == ["hidden.bin"]
        assert mail.parser_error_defects == []

    def test_failure_is_a_defect_and_the_rest_is_kept(self, monkeypatch):
        self._failing(monkeypatch, ZeroDivisionError("boom"))
        mail = mailparser.parse_from_string(self.RAW)
        assert mail.text_plain == ["visible"]
        assert mail.attachments == []
        (entry,) = mail.parser_error_defects
        assert entry["unit"] == "epilogue-recovery"
        assert entry["part"] == 0
        assert entry["exception"] == "ZeroDivisionError"
        assert 'filename="hidden.bin"' in entry["raw"]
        assert len(mail.mime_tree) == 3
        assert mail.mime_tree[0]["defects"].count("ParserErrorDefect") == 1
        assert mail.has_defects is True
        assert {
            "parser-errors": [
                "ParserErrorDefect: epilogue-recovery part 0: "
                "ZeroDivisionError"
            ]
        } in mail.defects

    def test_raw_is_bounded(self, monkeypatch):
        self._failing(monkeypatch, ZeroDivisionError("boom"))
        raw = self.RAW.replace("payload", "x" * 5000)
        (entry,) = mailparser.parse_from_string(raw).parser_error_defects
        assert len(entry["raw"]) <= utils.PARSER_ERROR_RAW_LIMIT
        assert entry["truncated"] is True

    def test_too_deep_part_keeps_original_message(self, monkeypatch):
        """A depth failure is local to the optional continuation."""
        self._failing(monkeypatch, RecursionError("deep"))
        mail = mailparser.parse_from_string(self.RAW)
        assert mail.text_plain == ["visible"]
        assert not mail.attachments
        assert (
            mail.resource_limit_defects[0]["reason"]
            == "epilogue-recovery-limit"
        )

    def test_memory_error_propagates(self, monkeypatch):
        self._failing(monkeypatch, MemoryError())
        with pytest.raises(MemoryError):
            mailparser.parse_from_string(self.RAW)

    def test_mail_parser_error_propagates(self, monkeypatch):
        self._failing(monkeypatch, MailParserError("stop"))
        with pytest.raises(MailParserError, match="stop"):
            mailparser.parse_from_string(self.RAW)


class TestNestedEpilogueOnTheCallerRoute:
    """The optional continuation respects its depth limit on every route."""

    @staticmethod
    def _raw(depth=1000):
        nested = "".join(
            f"Content-Type: multipart/mixed; boundary=b{i}\n\n--b{i}\n"
            for i in range(depth)
        )
        return (
            "From: a@b.example\n"
            "Content-Type: multipart/mixed; boundary=A\n\n"
            "--A\nContent-Type: text/plain\n\nvisible\n"
            "--A\nContent-Type: multipart/alternative; boundary=B\n\n"
            "x\n--A--\n"
            f"--A\n{nested}payload\n--A--\n"
        )

    @pytest.mark.parametrize("entry_point", ["caller", "parse", "factory"])
    def test_depth_limit_keeps_the_rest_of_the_message(self, entry_point):
        raw = self._raw()
        if entry_point == "caller":
            mail = MailParser(email.message_from_string(raw))
        elif entry_point == "parse":
            mail = MailParser()
            mail._message = email.message_from_string(raw)
            mail.parse()
        else:
            mail = mailparser.parse_from_string(raw)

        assert mail.text_plain == ["visible"]
        assert mail.has_defects
        assert mail.resource_limit_defects == [
            {
                "reason": "epilogue-recovery-limit",
                "part": 0,
                "filename": None,
                "recovered": False,
            }
        ]
        assert mail.message is not None
        assert "payload" in mail.message.epilogue
        assert not any(node["recovered"] for node in mail.mime_tree)

    def test_shallow_hidden_part_still_parses(self):
        mail = MailParser(email.message_from_string(self._raw(3)))
        assert mail.text_plain == ["visible", "payload"]
        assert any(
            detail.endswith("recovery incomplete")
            for group in mail.defects
            for detail in group.get("mime-epilogue", [])
        )


class TestMimeTreeEntries:
    """One part whose entry cannot be built keeps a minimal entry."""

    RAW = (
        "From: a@b.example\r\n"
        "Content-Type: multipart/mixed; boundary=B\r\n\r\n"
        "--B\r\nContent-Type: text/plain\r\n\r\nbody text\r\n"
        "--B\r\nContent-Type: application/x-msdownload; name=boom.bin\r\n"
        "Content-Disposition: attachment; filename=boom.bin\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\nTVqQAAMAAAAEAAAA\r\n"
        "--B\r\nContent-Type: application/zip; name=ok.zip\r\n"
        "Content-Disposition: attachment; filename=ok.zip\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\nUEsDBA==\r\n--B--\r\n"
    )

    @staticmethod
    def _fail_for_boom(monkeypatch, target, name):
        """Make a helper raise for the part named boom.bin only."""
        original = getattr(target, name)

        def wrapper(part, *args, **kwargs):
            if "boom.bin" in str(part.get("content-type", "")):
                raise KeyError("injected " + name)
            return original(part, *args, **kwargs)

        monkeypatch.setattr(target, name, wrapper)

    @pytest.mark.parametrize("helper", ["mime_filename", "mime_header_view"])
    def test_shared_helper_failure_keeps_the_tree(self, monkeypatch, helper):
        self._fail_for_boom(monkeypatch, core, helper)
        mail = mailparser.parse_from_string(self.RAW)
        assert [a["filename"] for a in mail.attachments] == ["ok.zip"]
        (entry,) = mail.parser_error_defects
        assert entry["part"] == 2
        assert entry["raw"].endswith(
            "Content-Disposition: attachment; filename=boom.bin"
        )
        tree = mail.mime_tree
        assert [e["index"] for e in tree] == [0, 1, 2, 3]
        assert tree[2]["parent"] == 0
        assert tree[2]["content_type"] == (
            "application/x-msdownload; name=boom.bin"
        )
        assert tree[2]["defects"] == ["ParserErrorDefect"]
        assert tree[3]["filename"] == "ok.zip"
        json.loads(mail.mime_tree_json)
        assert "boom.bin" in render_structure(mail)

    def test_failure_only_in_the_tree_is_recorded_once(self, monkeypatch):
        mail = mailparser.parse_from_string(self.RAW)
        assert mail.parser_error_defects == []
        assert mail.has_defects is False
        original = core.decode_header_part

        def wrapper(value, **kwargs):
            if value == "boom.bin":
                raise KeyError("injected")
            return original(value, **kwargs)

        monkeypatch.setattr(core, "decode_header_part", wrapper)
        tree = mail.mime_tree
        assert tree[2]["defects"] == ["ParserErrorDefect"]
        assert tree[2]["filename"] is None
        assert tree[3]["filename"] == "ok.zip"
        (entry,) = mail.parser_error_defects
        assert (entry["unit"], entry["part"]) == ("mime-part", 2)
        assert mail.has_defects is True
        assert mail.mime_tree is tree
        assert len(mail.parser_error_defects) == 1

    def test_failure_only_in_the_tree_reaches_the_mail(self, monkeypatch):
        mail = mailparser.parse_from_string(self.RAW)
        assert json.loads(mail.mail_json)["has_defects"] is False
        original = core.decode_header_part

        def wrapper(value, **kwargs):
            if value == "boom.bin":
                raise KeyError("injected")
            return original(value, **kwargs)

        monkeypatch.setattr(core, "decode_header_part", wrapper)
        mail.mime_tree
        for loaded in (
            json.loads(mail.mail_json),
            json.loads(mail.mail_partial_json),
        ):
            assert loaded["has_defects"] is True
            assert "ParserErrorDefect" in loaded["defects_categories"]
            (entry,) = loaded["parser_error_defects"]
            assert (entry["unit"], entry["part"]) == ("mime-part", 2)
            assert any("parser-errors" in d for d in loaded["defects"])
        assert mail.mail["parser_error_defects"] == mail.parser_error_defects

    def test_pass_through_error_in_the_tree_records_once(self, monkeypatch):
        mail = mailparser.parse_from_string(self.RAW)
        original = core.decode_header_part
        raised = []

        def wrapper(value, **kwargs):
            if value == "boom.bin":
                raise KeyError("injected")
            if value == "ok.zip" and not raised:
                raised.append(value)
                raise RecursionError("injected")
            return original(value, **kwargs)

        monkeypatch.setattr(core, "decode_header_part", wrapper)
        with pytest.raises((RecursionError, MailParserRecursionError)):
            mail.mime_tree
        tree = mail.mime_tree
        assert tree[3]["filename"] == "ok.zip"
        (entry,) = mail.parser_error_defects
        assert entry["part"] == 2
        assert len(json.loads(mail.mail_json)["parser_error_defects"]) == 1

    def test_failure_parse_already_reported_is_not_recorded_again(
        self, monkeypatch
    ):
        self._fail_for_boom(monkeypatch, core, "mime_filename")
        mail = mailparser.parse_from_string(self.RAW)
        before = list(mail.parser_error_defects)
        mail.mime_tree
        assert mail.parser_error_defects == before
        assert mail.mime_tree[2]["defects"].count("ParserErrorDefect") == 1

    def test_cli_structure_drawing_survives(self, monkeypatch):
        self._fail_for_boom(monkeypatch, core, "mime_header_view")
        mail = mailparser.parse_from_string(self.RAW)
        assert "ok.zip" in render_structure(mail)


class TestFirstWalk:
    """One part that fails in the first walk is one unit, not the parse."""

    def test_failed_part_is_reported_and_skipped(self, monkeypatch):
        original = MailParser._append_defects

        def wrapper(self, part, content_type, index):
            if index == 2:
                raise ZeroDivisionError("boom")
            return original(self, part, content_type, index)

        monkeypatch.setattr(MailParser, "_append_defects", wrapper)
        mail = mailparser.parse_from_string(MULTIPART)
        assert mail.text_plain == ["first text"]
        assert mail.text_html == ["<p>last</p>"]
        assert [a["filename"] for a in mail.attachments] == [
            "poison.bin",
            "good.bin",
        ]
        entries = mail.parser_error_defects
        assert entries == [defect("mime-part", part=2, raw="text/plain")]
        tree = mail.mime_tree
        assert len(tree) == 6
        assert tree[2]["defects"] == ["ParserErrorDefect"]
        assert tree[2]["roles"] == []
        assert tree[1]["defects"] == []
        assert_reported(
            mail,
            entries,
            ["ParserErrorDefect: mime-part part 2: ZeroDivisionError"],
        )

    def test_failed_container_blocks_inline_children(self, monkeypatch):
        raw = (
            "From: a@x.example\r\n"
            "Content-Type: multipart/mixed; boundary=O\r\n\r\n"
            "--O\r\nContent-Type: multipart/mixed; boundary=I\r\n"
            "Content-Disposition: attachment\r\n\r\n"
            "--I\r\nContent-Type: text/plain\r\n"
            'Content-Disposition: inline; filename="n.txt"\r\n\r\n'
            "inner\r\n--I--\r\n"
            "--O--\r\n"
        )
        original = MailParser._append_defects

        def wrapper(self, part, content_type, index):
            if index == 1:
                raise ZeroDivisionError("boom")
            return original(self, part, content_type, index)

        reference = mailparser.parse_from_string(raw)
        monkeypatch.setattr(MailParser, "_append_defects", wrapper)
        mail = mailparser.parse_from_string(raw)
        # The container is lost with its own attachment, and its named
        # inline child is not newly exposed as body text.
        assert reference.text_plain == []
        assert mail.text_plain == []
        assert [a["filename"] for a in mail.attachments] == ["n.txt"]
        assert [d["part"] for d in mail.parser_error_defects] == [1]


class TestReceivedDate:
    """The date of one hop is a unit of the Received header."""

    def test_failed_date_keeps_the_hop_as_raw_text(self, monkeypatch):
        original = utils.parse_mail_date

        def wrapper(value, *args, **kwargs):
            if "09:00:00" in value:
                raise ZeroDivisionError("boom")
            return original(value, *args, **kwargs)

        monkeypatch.setattr(utils, "parse_mail_date", wrapper)
        mail = mailparser.parse_from_string(RAW)
        first, second = mail.received
        # The header written first on the wire is the last hop.
        assert first["hop"] == 1
        assert first["raw"].startswith("from b.example")
        assert set(first) == {"raw", "hop", "delay"}
        assert second["hop"] == 2
        assert second["date_utc"] == "2024-01-01T10:00:00+00:00"
        assert second["from"] == "a.example (a.example [192.0.2.1])"
        entries = mail.parser_error_defects
        assert entries == [
            defect(
                "received-header",
                header="received",
                occurrence=1,
                raw=first["raw"],
            )
        ]
        assert_reported(
            mail,
            entries,
            [
                "ParserErrorDefect: received-header received[1]: "
                "ZeroDivisionError"
            ],
        )
