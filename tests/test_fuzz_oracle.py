"""Deterministic mutation oracle for the parser's failure contract.

Every message of ``tests/mails`` is mutated a bounded number of times
with a handful of structural and byte-level mutators.  Each variant goes
through ``parse_from_bytes`` and ``parse_from_string`` and must satisfy:

* nothing but a ``MailParserError`` is raised, and never a
  ``MailParserUnexpectedError``: that net exists so that one bug cannot
  stop a worker, and a failure that reaches it is outside every unit;
* no unit failed unexpectedly (``ParserErrorDefect`` is absent): a unit
  that fails is a bug of the parser, reported as defect only so that one
  message cannot stop a worker;
* ``mail_json`` encodes as UTF-8;
* ``message_as_string``, ``mime_tree``, ``headers_json``,
  ``received_json``, ``get_server_ipaddress()`` and the structure
  drawing are readable or raise a ``MailParserError`` other than
  ``MailParserUnexpectedError``.

RFC 5322 section 5: input is hostile, so malformed variants must end in a
defect or a controlled error, never in a crash or a silent loss.
"""

import random
from pathlib import Path

import pytest

import mailparser
from mailparser.core import MailParser
from mailparser.exceptions import MailParserError, MailParserUnexpectedError
from mailparser.structure import render_structure

CORPUS = sorted((Path(__file__).parent / "mails").iterdir())
VARIANTS = 40
SNIPPETS = (
    "--",
    "=?utf-8?b?",
    "\xff",
    "\r\n",
    'boundary="',
    "charset=",
    "\ud800",
)


def flip_bytes(rng, text):
    """Replace a few characters by random 8-bit ones."""
    chars = list(text)
    for _ in range(rng.randint(1, 8)):
        if chars:
            chars[rng.randrange(len(chars))] = chr(rng.randrange(256))
    return "".join(chars)


def truncate(rng, text):
    """Cut the message at a random point."""
    return text[: rng.randrange(len(text) + 1)]


def insert_snippet(rng, text):
    """Insert one of the fragments that stress MIME and header syntax."""
    position = rng.randrange(len(text) + 1)
    return text[:position] + rng.choice(SNIPPETS) + text[position:]


def delete_line(rng, text):
    """Remove one random line."""
    lines = text.splitlines(keepends=True)
    if lines:
        del lines[rng.randrange(len(lines))]
    return "".join(lines)


MUTATORS = (flip_bytes, truncate, insert_snippet, insert_snippet, delete_line)


def variants(text, rng):
    """Yield the original message and its mutations, with descriptions."""
    yield "original", text
    for number in range(1, VARIANTS):
        chosen = [rng.choice(MUTATORS) for _ in range(rng.randint(1, 3))]
        mutated = text
        for mutator in chosen:
            mutated = mutator(rng, mutated)
        yield f"#{number} " + "+".join(m.__name__ for m in chosen), mutated


def controlled(read, label):
    """Run one read: success or a ``MailParserError`` that is no bug."""
    try:
        return read()
    except MailParserUnexpectedError as error:
        raise AssertionError((label, "unexpected failure", error)) from error
    except MailParserError:
        return None


def check(parse, data, label):
    """Apply the oracle to one parse of one variant."""
    mail = controlled(lambda: parse(data), label)
    if mail is None:
        return
    for read in (
        lambda: mail.message_as_string,
        lambda: mail.mime_tree,
        lambda: mail.headers_json,
        lambda: mail.received_json,
        lambda: mail.get_server_ipaddress("example"),
        lambda: render_structure(mail),
    ):
        controlled(read, label)
    # After the reads: the tree is built on first read, and a unit that
    # fails there is recorded then.
    assert "ParserErrorDefect" not in mail.defects_categories, (
        label,
        mail.parser_error_defects,
    )
    mail.mail_json.encode("utf-8")


@pytest.mark.parametrize("path", CORPUS, ids=lambda path: path.name)
def test_mutated_corpus_obeys_the_failure_contract(path):
    rng = random.Random(0)
    text = path.read_bytes().decode("utf-8", "surrogateescape")
    for description, variant in variants(text, rng):
        label = f"{path.name} {description}"
        check(mailparser.parse_from_string, variant, label + " (str)")
        try:
            octets = variant.encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:
            continue
        check(mailparser.parse_from_bytes, octets, label + " (bytes)")


@pytest.mark.parametrize(
    "target", ["_build_header_index", "_build_mime_tree", "_make_mail"]
)
def test_oracle_fails_on_a_failure_outside_every_unit(monkeypatch, target):
    """The net of ``MailParserUnexpectedError`` is no pass for the oracle."""

    def boom(self, *args, **kwargs):
        raise ZeroDivisionError("bug outside any unit")

    monkeypatch.setattr(MailParser, target, boom)
    with pytest.raises(AssertionError, match="unexpected failure"):
        check(
            mailparser.parse_from_string,
            "Subject: x\r\n\r\nbody\r\n",
            "demo",
        )


def test_oracle_fails_on_a_unit_only_the_tree_reads(monkeypatch):
    """A part whose size fails is a unit of ``mime_tree`` alone."""

    def boom(part):
        raise ZeroDivisionError("bug in the tree only")

    monkeypatch.setattr(MailParser, "_decoded_size", staticmethod(boom))
    with pytest.raises(AssertionError, match="demo"):
        check(
            mailparser.parse_from_string,
            "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Content-Disposition: attachment; filename=a.bin\r\n"
            "Content-Transfer-Encoding: base64\r\n\r\nQUJD\r\n--B--\r\n",
            "demo",
        )
