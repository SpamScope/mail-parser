"""Checks for MIME continuation framing and recovered output."""

from email.errors import StartBoundaryNotFoundDefect
from email.message import EmailMessage
from email.policy import SMTP

import pytest

from mailparser import MailParser, core, parse_from_bytes, parse_from_string
from mailparser.epilogue import (
    EpilogueFeedParser,
    EpilogueLimitError,
    epilogue_spans,
)


def _multipart():
    """Return a regular multipart entity with two distinguishable leaves."""
    message = EmailMessage(policy=SMTP)
    message["From"] = "sender@example.org"
    message["Date"] = "Sat, 5 Dec 2026 12:00:00 +0100"
    message.set_content("text leaf")
    message.add_attachment(
        b"attachment bytes",
        maintype="application",
        subtype="octet-stream",
        filename="note.bin",
    )
    message.set_boundary("parts")
    return message


@pytest.mark.parametrize("line_end", ["\r\n", "\r", "\n"])
def test_candidate_scanner_reads_disjoint_mime_entities(line_end):
    """Check framing on the body of a regular multipart entity."""
    message = _multipart()
    _, _, body = message.as_string().partition("\r\n\r\n")
    body = body.replace("\r\n", line_end)
    candidates = [
        body[left:right] for left, right in epilogue_spans(body, "parts")
    ]
    assert candidates == [
        part.as_string().replace("\r\n", line_end)
        for part in message.iter_parts()
    ]


def test_candidate_scanner_ignores_boundary_mentions():
    """A boundary mention and a line with a suffix are ordinary text."""
    text = "Here is --parts in a sentence.\n--partsworth\n"
    assert list(epilogue_spans(text, "parts")) == []


def test_recovery_budget_counts_parent_header_reads():
    """Charge for the parent's Content-Type before opening a child."""
    reader = EpilogueFeedParser(
        core.RecoveringMessage,
        core.RECOVERING_POLICY,
        10,
        1,
        "text/plain",
    )
    with pytest.raises(EpilogueLimitError):
        reader.feed(_multipart().as_string())
    assert reader.remaining == 9


def test_candidate_scanner_retains_completed_spans_before_a_truncation():
    """The last entity of a truncated multipart body has no proven end."""
    message = _multipart()
    _, _, body = message.as_string().partition("\r\n\r\n")
    truncated, _, _ = body.rpartition("--parts--")
    complete, incomplete = list(epilogue_spans(truncated, "parts"))

    first, second = [part.as_string() for part in message.iter_parts()]
    assert truncated[slice(*complete)] == first
    assert incomplete[1] is None
    assert truncated[incomplete[0] :] == second + "\r\n"


def test_ordinary_epilogue_stays_available_without_diagnostics():
    """A regular MIME epilogue is still distinct from body and attachments."""
    message = _multipart()
    message.epilogue = "Here is --parts in a sentence."
    mail = parse_from_bytes(message.as_bytes())

    assert mail.message is not None
    assert mail.message.epilogue == message.epilogue
    assert mail.text_plain == ["text leaf\r\n"]
    assert [a["filename"] for a in mail.attachments] == ["note.bin"]
    assert mail.has_defects is False
    assert not any(node["recovered"] for node in mail.mime_tree)


def test_unrelated_defect_does_not_change_plain_epilogue():
    """An independent defect cannot promote an in-text boundary mention."""
    message = _multipart()
    message.epilogue = "The --parts and --parts-- markers name this multipart."
    next(message.iter_parts()).defects.append(StartBoundaryNotFoundDefect())
    mail = MailParser(message)

    assert mail.defects_categories == {"StartBoundaryNotFoundDefect"}
    assert not any(node["recovered"] for node in mail.mime_tree)
    assert mail.text_plain == ["text leaf\n"]
    assert (
        message.epilogue
        == "The --parts and --parts-- markers name this multipart."
    )


@pytest.mark.parametrize("factory", [parse_from_bytes, parse_from_string])
@pytest.mark.parametrize(
    "outcome", ["complete", "partial", "limited", "metadata_error"]
)
def test_recovery_reports_progress_without_changing_original(
    factory, outcome, monkeypatch
):
    """Drive selected spans through both parser entry points."""
    message = EmailMessage(policy=SMTP)
    message["From"] = "sender@example.org"
    message["Date"] = "Sat, 5 Dec 2026 12:00:00 +0100"
    message.set_content("original body")
    message.make_mixed()
    message.set_boundary("original")
    first, second = [part.as_string() for part in _multipart().iter_parts()]
    original_epilogue = first + second
    message.epilogue = original_epilogue
    last_end = None if outcome == "partial" else len(original_epilogue)
    monkeypatch.setattr(
        core,
        "epilogue_spans",
        lambda *_: iter(
            [
                (0, len(first)),
                (len(first), last_end),
            ]
        ),
    )
    if outcome == "limited":
        monkeypatch.setattr(core, "_EPILOGUE_PART_LIMIT", 1)
    elif outcome == "metadata_error":
        original = MailParser._append_defects

        def append_defects(mail, part, content_type, index):
            if part.get_payload() == "text leaf\r\n":
                raise ValueError("could not assess recovered text part")
            original(mail, part, content_type, index)

        monkeypatch.setattr(MailParser, "_append_defects", append_defects)

    raw = (
        message.as_bytes()
        if factory is parse_from_bytes
        else message.as_string()
    )
    mail = factory(raw)
    assert mail.message.epilogue == original_epilogue
    expected_body = ["original body\r\n"]
    if outcome != "metadata_error":
        expected_body.append("text leaf\r\n")
    assert mail.text_plain == expected_body
    assert mail.has_defects
    assert "MimeEpilogueDefect" in mail.mime_tree[0]["defects"]
    recovered = [node for node in mail.mime_tree if node["recovered"]]
    assert recovered[0]["parent"] == 0
    if outcome == "metadata_error":
        assert recovered[0]["defects"] == ["ParserErrorDefect"]
        assert mail.parser_error_defects[0]["part"] == recovered[0]["index"]
    else:
        assert recovered[0]["roles"] == ["body"]
    if outcome in ("complete", "metadata_error"):
        assert [a["filename"] for a in mail.attachments] == ["note.bin"]
        assert recovered[1]["attachment"] == 0
    else:
        assert not mail.attachments
        assert len(recovered) == 1
    if outcome in ("partial", "metadata_error"):
        detail = next(
            entry["mime-epilogue"]
            for entry in mail.defects
            if "mime-epilogue" in entry
        )
        assert detail[0].endswith("recovery incomplete")
    assert bool(mail.resource_limit_defects) == (outcome == "limited")
