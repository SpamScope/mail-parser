"""Return-Path evidence and additive structural diagnostics."""

import json

import pytest

import mailparser


def _mail(*fields):
    """Parse ordinary message metadata with the supplied trace fields."""
    return mailparser.parse_from_string(
        "\r\n".join((*fields, "Subject: intact", "", "body"))
    )


@pytest.mark.parametrize(
    "fields",
    [
        (),
        ("Return-Path: <bounce@example.test>",),
        ("Return-Path: <>",),
        ("Return-Path: (note) < (note) >",),
    ],
)
def test_ordinary_trace_is_not_flagged(fields):
    """The field can be absent, ordinary, null, or contain CFWS."""
    mail = _mail(*fields)
    assert mail.return_path_header_defects == []
    assert "ReturnPathHeaderDefect" not in mail.defects_categories
    assert "return_path_header_defects" not in mail.mail
    assert mail.subject == "intact"


def test_repeated_values_are_preserved():
    """Identical repeated metadata remains available and is diagnosed."""
    value = "<bounce@example.test>"
    mail = _mail(f"Return-Path: {value}", f"return-path: {value}")
    expected = [
        {
            "header": "return-path",
            "reason": "multiple-return-path",
            "occurrences": 2,
        }
    ]
    assert mail.return_path == [value, value]
    raw = mail.return_path_raw
    assert isinstance(raw, str)
    assert json.loads(raw) == [value, value]
    assert mail.headers["Return-Path"] == [value, value]
    assert mail.return_path_header_defects == expected
    assert mail.has_defects
    assert "ReturnPathHeaderDefect" in mail.defects_categories
    for output in (mail.mail_json, mail.mail_partial_json):
        assert json.loads(output)["return_path_header_defects"] == expected


def test_missing_angle_delimiters_preserve_value():
    """An incomplete or non-path field remains forensic evidence."""
    value = "not-an-address"
    mail = _mail(f"Return-Path: {value}")
    assert mail.return_path == value
    raw = mail.return_path_raw
    assert isinstance(raw, str)
    assert json.loads(raw) == [value]
    assert mail.return_path_header_defects == [
        {
            "header": "return-path",
            "reason": "invalid-return-path",
            "detail": "missing-angle-brackets",
            "occurrence": 0,
        }
    ]
    assert mail.has_defects
    assert mail.body == "body"


def test_parse_resets_return_path_diagnostics():
    """Repeated parsing does not accumulate metadata."""
    mail = _mail("Return-Path: <>", "Return-Path: <>")
    original = mail.return_path_header_defects.copy()
    mail.parse()
    assert mail.return_path_header_defects == original
