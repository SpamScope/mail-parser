"""Deterministic mutation oracle for the parser's failure contract.

Every message of ``tests/mails`` is mutated a bounded number of times
with a handful of structural and byte-level mutators.  Each variant goes
through ``parse_from_bytes`` and ``parse_from_string`` and must satisfy:

* nothing but a ``MailParserError`` is raised;
* no unit failed unexpectedly (``ParserErrorDefect`` is absent): a unit
  that fails is a bug of the parser, reported as defect only so that one
  message cannot stop a worker;
* ``mail_json`` encodes as UTF-8;
* ``message_as_string`` is readable or raises a ``MailParserError``.

RFC 5322 section 5: input is hostile, so malformed variants must end in a
defect or a controlled error, never in a crash or a silent loss.
"""

import random
from pathlib import Path

import pytest

import mailparser
from mailparser.exceptions import MailParserError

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


def check(parse, data, label):
    """Apply the oracle to one parse of one variant."""
    try:
        mail = parse(data)
    except MailParserError:
        return
    assert "ParserErrorDefect" not in mail.defects_categories, (
        label,
        mail.parser_error_defects,
    )
    mail.mail_json.encode("utf-8")
    try:
        mail.message_as_string
    except MailParserError:
        pass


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
