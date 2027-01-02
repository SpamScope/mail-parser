#!/usr/bin/env python

"""
Copyright 2016 Fedele Mantuano (https://twitter.com/fedelemantuano)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import contextlib
import contextvars
import email
import email.charset
import email.errors
import email.header
import email.message
import email.utils
import functools
import hashlib
import inspect
import ipaddress
import json
import logging
import os
import random
import re
import stat
import string
import subprocess
import sys
import tempfile
import traceback
from collections import Counter, namedtuple
from email.errors import HeaderParseError, MessageError
from email.generator import Generator
from email.header import decode_header
from email.headerregistry import HeaderRegistry
from email.message import Message
from email.policy import Compat32, EmailPolicy
from typing import Any, NamedTuple
from unicodedata import category, normalize

from mailparser.addresses import (
    encoded_word_charset,
    has_control_characters,
    has_invalid_encoded_text,
    has_spaced_encoded_text,
    is_charset_name,
    is_delimited,
    is_punycode,
    parse_address_header,
)
from mailparser.const import (
    _ENCODED_WORD_RE,
    _IPV6_TAG_RE,
    _SPACED_ENCODED_WORD_RE,
    ADDRESSES_HEADERS,
    BOUNDARY_NOT_BCHARS_RE,
    IPV4_TOKEN_RE,
    IPV6_TOKEN_RE,
    NAME_CHARS,
    OTHERS_PARTS,
)
from mailparser.dates import date_diagnostics, parse_mail_date
from mailparser.exceptions import (
    MailParserError,
    MailParserOSError,
    MailParserOutlookError,
    MailParserPathError,
    MailParserReceivedParsingError,
    MailParserRecursionError,
)
from mailparser.received import (
    _FWS,
    extract_envelope_address,
    helo_argument_spans,
    split_received,
)
from mailparser.serialization import bounded_flatten, stored_text

log = logging.getLogger(__name__)

# Upper bound (seconds) for the external ``msgconvert`` conversion.  Without it
# a hung or malicious helper would block the calling worker indefinitely.
_MSGCONVERT_TIMEOUT = 60

# What a codec named by the sender raises when it cannot be applied: an
# unknown or non-text codec, an octet it refuses, a NUL in its name.
_CHARSET_ERRORS = (LookupError, UnicodeError, ValueError)


class InvalidCharsetName(LookupError):
    """A sender-chosen charset name outside RFC 2978 section 2.3.

    It is a ``LookupError``: every path that recovers from a charset
    that names no codec recovers from this one, and none reaches the
    codec registry, which reads ``utf-8\u00e9`` as ``utf-8``.
    """


class PunycodeCharset(InvalidCharsetName):
    """A sender-chosen charset that resolves to the punycode codec.

    It is an ``InvalidCharsetName``, so every recovery for a charset
    that names no codec applies (the body is read as the email package
    reads an unknown charset, never decoded with punycode), but it
    keeps its own type: the defect detail names the reason. Decoding
    with punycode is quadratic in the length of the text (CWE-407).
    """


def checked_charset(name):
    """Return a charset name that is safe to give to a codec lookup.

    Args:
        name (str): sender-chosen charset name, without language suffix

    Returns:
        str: the same name

    Raises:
        InvalidCharsetName: if the name is empty, longer than 40
            characters or holds a character outside RFC 2978 section 2.3
        PunycodeCharset: if the name, an alias included, is punycode
    """
    if not is_charset_name(name):
        raise InvalidCharsetName(f"ill-formed charset name: {name[:41]!r}")
    if is_punycode(name):
        raise PunycodeCharset("punycode is no charset for message text")
    return name


def _checked_param(value):
    """Check the charset of an RFC 2231 parameter before it is decoded.

    Args:
        value: what ``get_param()`` returned: a str or, for an RFC 2231
            value, a ``(charset, language, text)`` tuple

    Raises:
        InvalidCharsetName: if the tuple names an ill-formed charset
    """
    if isinstance(value, tuple) and value[0]:
        checked_charset(value[0])


# What a generator raises for a part it cannot write: a charset that
# refuses the octets, or a header it will not fold. ``Header.encode()``
# takes a form feed for a line break, which the feed parser does not.
_FLATTEN_ERRORS = (*_CHARSET_ERRORS, MessageError)
# The two a header is refused with. ``HeaderWriteError`` came with the
# fix of CVE-2024-6923, which a release may lack.
_HEADER_ERRORS = (
    HeaderParseError,
    getattr(email.errors, "HeaderWriteError", HeaderParseError),
)

# The code of the call that flattens one part: the generator runs it for
# the message and, nested, for every sub-part.  ``msg`` is its part and
# ``policy`` the policy it writes that part under.
_FLATTEN_CODE = Generator.flatten.__code__

# The headers whose parameters the parser reads.
_SECTION = email.utils.rfc2231_continuation  # type: ignore[attr-defined]
_PARAMETER_HEADERS = ("content-type", "content-disposition")

# Headers shared by the metadata and payload readers.
_CTE = "content-transfer-encoding"
_READING_HEADERS = (*_PARAMETER_HEADERS, "content-id", _CTE)

# RFC 2045 section 5.1: printable ASCII except tspecials and space.
_MIME_TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`{|}~-]+")

# Header values whose decoded parameters are kept while a message is
# parsed.  A part is asked for the same two values by several accessors
# in a row, and by the email package itself.
_PARAMS_CACHE_SIZE = 8

# True while ``as_string_safe()`` runs a generator over a part.
_FLATTENING = contextvars.ContextVar("mailparser_flattening", default=False)


# The ``strict`` keyword was added to ``email.utils.getaddresses`` in Python
# 3.13 (and backported only to later security patch releases of 3.9-3.12,
# e.g. 3.11.10).  mail-parser supports Python 3.9 and later, so on
# an earlier patch release the keyword is absent and passing it raises
# ``TypeError: getaddresses() got an unexpected keyword argument 'strict'``
# (parsedmarc #808).  The signature is fixed for the running interpreter, so
# detect support once at import time.
_GETADDRESSES_SUPPORTS_STRICT = (
    "strict" in inspect.signature(email.utils.getaddresses).parameters
)


def _getaddresses(fieldvalues: list[str]) -> list[tuple[str, str]]:
    """
    Call ``email.utils.getaddresses`` with strict parsing when available.

    Args:
        fieldvalues (list[str]): raw address header values to parse.

    Returns:
        list[tuple[str, str]]: list of ``(display_name, email_addr)`` tuples,
            as returned by ``email.utils.getaddresses``.
    """
    if _GETADDRESSES_SUPPORTS_STRICT:
        return email.utils.getaddresses(fieldvalues, strict=True)
    return email.utils.getaddresses(fieldvalues)


def raw_header_text(value: str) -> str:
    """Return the text a raw header value carries.

    ``BytesParser`` stores every header as ASCII and keeps the original
    octets as surrogate escapes, valid UTF-8 included. Reading the octets
    back turns ``Caf\\udcc3\\udca9`` into ``Café``, while an octet that is
    not UTF-8 stays a visible ``\\udcXX`` surrogate for the scanners to
    report. A value parsed from a ``str`` can hold a surrogate that stands
    for no octet, such as ``\\ud800``, or a non-ASCII character next to an
    escape; ``surrogateescape`` refuses both, and the text is returned as
    the caller wrote it. RFC 6532 section 3.2 requires valid UTF-8, so
    the surrogate remains evidence either way.

    Args:
        value: raw header value, as ``Message.raw_items()`` returns it.

    Returns:
        str: the header text with its valid UTF-8 octets decoded.
    """
    try:
        octets = value.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return value
    return octets.decode("utf-8", "surrogateescape")


def _header_text(header: email.header.Header) -> str:
    """Return the text of a ``Header`` with invalid octets kept visible.

    Address identity must not pass through ported_string's NFC
    normalization, decode errors="ignore", or Unicode whitespace
    stripping. Keep invalid octets as surrogates for the scanner to
    flag, rather than joining their neighbours into a new mailbox.
    """
    try:
        encoded = header.encode()
    except UnicodeEncodeError:
        # ``Header.encode()`` reads every surrogate as an escaped octet.
        # The ``unknown-8bit`` Header the email package builds for a str
        # holding a surrogate outside U+DC80..U+DCFF, or a non-ASCII
        # character next to one, therefore refuses to encode, as does
        # ``str()`` on it: read the text the Header holds instead.
        chunks = header._chunks  # type: ignore[attr-defined]
        return raw_header_text("".join(text for text, _ in chunks))
    chunks = []
    for data, charset in decode_header(encoded):
        if isinstance(data, bytes):
            charset = charset if charset != "unknown-8bit" else "utf-8"
            try:
                data = data.decode(
                    checked_charset(charset or "utf-8"), "surrogateescape"
                )
            except (LookupError, UnicodeError):
                data = data.decode("utf-8", "surrogateescape")
        chunks.append(data)
    return "".join(chunks)


def get_addresses(
    raw_header: str | email.header.Header | None,
    *,
    defects: list | None = None,
    decode_names: bool = False,
) -> list[tuple[str, str]]:
    """Parse mailboxes with structural recovery for forensic input.

    RFC 5322 sections 3.2, 3.4 and 4 distinguish phrases, comments and
    angle-addrs. Unquoted email-like display names are recovered only when
    a single complete angle-addr establishes the mailbox. Ambiguous items
    are retained in diagnostics rather than promoted to mailbox identities.

    Args:
        raw_header: raw header string, email Header object, or None.
        defects: optional list to receive recovery/ambiguity evidence.
        decode_names: decode display words in their lexical context. The
            default retains encoded words for existing helper callers.

    Returns:
        List of (display_name, address) tuples. An absent/empty string
        retains the stdlib empty-result convention for existing callers.
    """
    if raw_header is None:
        return []
    if isinstance(raw_header, email.header.Header):
        raw_header = _header_text(raw_header)
    else:
        raw_header = raw_header_text(str(raw_header))
    if not raw_header.strip(" \t\r\n"):
        return _getaddresses([raw_header])
    parsed, diagnostics = parse_address_header(
        raw_header, _getaddresses, decode_names=decode_names
    )
    if defects is not None:
        defects.extend(diagnostics)
    return parsed or [("", "")]


def custom_log(level="WARNING", name=None, *, handler=None):
    """
    This function returns a custom logger that writes to standard error,
    so that standard output holds only what the caller asked to print.
    :param level: logging level
    :type level: str
    :param name: logger name
    :type name: str
    :param handler: optional caller-owned handler, defaults to stderr
    :return: logger
    """
    if name:
        log = logging.getLogger(name)
    else:
        log = logging.getLogger()
    log.setLevel(level)
    if handler is None:
        handler = logging.StreamHandler(sys.stderr)
    formatter = logging.Formatter(
        "%(asctime)s | "
        "%(name)s | "
        "%(module)s | "
        "%(funcName)s | "
        "%(lineno)d | "
        "%(levelname)s | "
        "%(message)s"
    )
    handler.setFormatter(formatter)
    log.addHandler(handler)
    return log


def sanitize(func):
    """NFC is the normalization form recommended by W3C."""

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        return normalize("NFC", func(*args, **kwargs))

    return wrapper


@sanitize
def ported_string(raw_data, encoding="utf-8", errors="ignore"):
    """
    Give as input raw data and output a str in Python 3.

    Args:
        raw_data: bytes or str to convert to str
        encoding: string giving the name of an encoding
        errors: specifies the treatment of characters
            which are invalid in the input encoding

    Returns:
        str
    """

    if not raw_data:
        return str()

    if isinstance(raw_data, email.header.Header):
        return str(raw_data)

    if isinstance(raw_data, str):
        return raw_data

    # raw_data is bytes, decode it. The "undefined" codec raises a bare
    # UnicodeError rather than UnicodeDecodeError, so catch the base class.
    try:
        return str(raw_data, encoding)
    except (LookupError, UnicodeError):
        return str(raw_data, "utf-8", errors)


HeaderDiagnostic = namedtuple("HeaderDiagnostic", "reason raw detail failed")
HeaderDiagnostic.__doc__ = (
    "Evidence about the encoded words of one header value. ``failed`` is "
    "true when the value could not be decoded and stays literal."
)

# Text kept around a glued encoded word in a diagnostic, per side.
_GLUE_CONTEXT = 16


def _glued_span(source, start, end):
    """Return an encoded word with the text glued to it, bounded."""
    left, right = start, end
    while (
        left > max(0, start - _GLUE_CONTEXT) and not source[left - 1].isspace()
    ):
        left -= 1
    while (
        right < min(len(source), end + _GLUE_CONTEXT)
        and not source[right].isspace()
    ):
        right += 1
    return source[left:right]


def _encoded_word_flaws(source):
    """Find encoded words that break RFC 2047 without stopping decoding.

    One diagnostic per reason, for the first offending span, so a value
    made of many of them costs no more evidence than one.

    Args:
        source: header text

    Returns:
        dict: reason to the text of its first span, in order of finding
    """
    flaws = {}
    for match in _SPACED_ENCODED_WORD_RE.finditer(source):
        if has_spaced_encoded_text(match):
            flaws.setdefault("invalid-encoded-word", match.group())
        elif "undelimited-encoded-word" not in flaws and not is_delimited(
            source, match.start(), match.end(), comment=True, quoted=True
        ):
            flaws["undelimited-encoded-word"] = _glued_span(
                source, match.start(), match.end()
            )
    return flaws


def _header_text_chunks(source, flaws=None):
    """Decode encoded tokens without recoding their literal Unicode spans.

    Args:
        source: header text
        flaws: optional dict that receives, per reason, the first word
            whose decoded text holds a control character
    """
    position = 0
    for match in _ENCODED_WORD_RE.finditer(source):
        literal = source[position : match.start()]
        # Only ASCII folding whitespace between encoded words disappears.
        if not position or literal.strip(" \t\r\n"):
            yield literal
        if has_invalid_encoded_text(match):
            raise ValueError("invalid base64 payload in encoded word")
        checked_charset(encoded_word_charset(match))
        for data, charset in decode_header(match.group()):
            if isinstance(data, bytes):
                # RFC 2231 language metadata is not part of the codec name.
                encoding = (charset or "utf-8").split("*", 1)[0]
                data = data.decode(encoding)
            if flaws is not None and has_control_characters(data):
                flaws.setdefault(
                    "control-characters-in-encoded-word", match.group()
                )
            yield data
        position = match.end()
    yield source[position:]


def literal_text(value):
    """Return a header value as text that is safe to serialize.

    Octets the email package carries as surrogate escapes are read back as
    UTF-8.  Octets that are not valid UTF-8 stay visible as ``\\xNN``
    escapes instead of being dropped or replaced.

    Args:
        value: raw header value

    Returns:
        str: text that encodes as UTF-8
    """
    text = stored_text(value)
    try:
        octets = text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        # A caller parsing a str can supply surrogates that are not octets.
        return text.encode("utf-8", "backslashreplace").decode("utf-8")
    return octets.decode("utf-8", "backslashreplace")


# Bounds of the text a failed unit reports: the raw value and the
# exception message are both chosen by the sender.
PARSER_ERROR_RAW_LIMIT = 1024
PARSER_ERROR_DETAIL_LIMIT = 200
# A failure that is a decision of the parser, not a bug confined to one
# unit: the hierarchy, the stack and the memory keep their own handling.
PASS_THROUGH_ERRORS = (MailParserError, RecursionError, MemoryError)


class BoundedText(str):
    """Text already bounded by its builder, with the cut it made.

    Attributes:
        truncated (bool): whether the builder cut the evidence
    """

    truncated = False


def bounded_lines(lines, limit):
    """Join lines, each shown with at most ``limit`` characters.

    Every line is escaped by ``literal_text()`` and then bounded, so
    the bound holds for what is reported, not for what was read.  A cut
    never leaves a fragment of an escape.

    Args:
        lines (list of str): the lines to show
        limit (int): maximum length of a shown line

    Returns:
        BoundedText: the lines joined by line breaks
    """
    shown = []
    cut = False
    for line in lines:
        # Escaping only lengthens text: cutting the input first is safe.
        text = literal_text(line[:limit])
        if len(text) > limit or len(line) > limit:
            cut = True
        if len(text) > limit:
            text = text[:limit]
            start = text.rfind("\\")
            if start > limit - 6:
                text = text[:start]
        shown.append(text)
    result = BoundedText("\n".join(shown))
    result.truncated = cut
    return result


class UnitGuard:
    """Context manager that turns an unexpected failure into a defect.

    One guard covers one unit of the message: a header occurrence, a
    Received hop, a MIME part.  An ``Exception`` raised inside it is
    logged with its traceback, reported to ``sink`` as a defect dict and
    swallowed, so the neighbouring units still parse.  ``MailParserError``,
    ``RecursionError`` and ``MemoryError`` are never caught, and neither
    is anything that is not an ``Exception``.

    Attributes:
        failed (bool): whether the unit raised and was swallowed
    """

    def __init__(
        self, unit, sink, *, header=None, occurrence=None, part=None, raw=""
    ):
        """Describe the unit.

        Args:
            unit (str): kind of unit, such as ``"address-header"``
            sink (callable): receives the defect dict of a failure; None
                disables the guard and every exception propagates
            header (str): lowercased header name, when the unit has one
            occurrence (int): zero-based occurrence of the header
            part (int): index of the MIME part, when the unit has one
            raw (str): wire text of the unit, kept as evidence
        """
        self.unit = unit
        self.sink = sink
        self.header = header
        self.occurrence = occurrence
        self.part = part
        self.raw = raw
        self.failed = False

    def __enter__(self):
        """Start guarding the unit."""
        return self

    def __exit__(self, exc_type, exc, traceback):
        """Report an unexpected failure and swallow it.

        Returns:
            bool: True when the exception was reported and swallowed
        """
        if (
            self.sink is None
            or exc is None
            or not isinstance(exc, Exception)
            or isinstance(exc, PASS_THROUGH_ERRORS)
        ):
            return False
        self.failed = True
        # The raw value is attacker-sized: it goes to the defect, never
        # to the log.
        log.error(
            "Unexpected %s in unit %s (header %r, occurrence %r, part %r)",
            exc_type.__name__,
            self.unit,
            self.header,
            self.occurrence,
            self.part,
            exc_info=(exc_type, exc, traceback),
        )
        text = str(self.raw)
        truncated = len(text) > PARSER_ERROR_RAW_LIMIT or getattr(
            self.raw, "truncated", False
        )
        self.sink(
            {
                "reason": "unexpected-parser-error",
                "unit": self.unit,
                "header": self.header,
                "occurrence": self.occurrence,
                "part": self.part,
                "raw": literal_text(text[:PARSER_ERROR_RAW_LIMIT])[
                    :PARSER_ERROR_RAW_LIMIT
                ],
                "truncated": truncated,
                "recovered": False,
                "exception": exc_type.__name__,
                "detail": literal_text(str(exc)[:PARSER_ERROR_DETAIL_LIMIT])[
                    :PARSER_ERROR_DETAIL_LIMIT
                ],
            }
        )
        return True


def decode_header_part(header, *, defects=None):
    """
    Given a raw header returns a decoded header

    Args:
        header (string): header to decode
        defects (list): optional destination for ``HeaderDiagnostic``
            evidence: a value that cannot be decoded (``failed``), and
            encoded words that break RFC 2047 but are still read

    Returns:
        str
    """
    if not header:
        return str()

    flaws = {}
    try:
        source = header
        if isinstance(source, str):
            # BytesParser stores valid UTF-8 as surrogateescaped ASCII.
            # Reconstruct its octets before judging Unicode validity.
            source = source.encode("utf-8", "surrogateescape").decode("utf-8")
        elif isinstance(source, email.header.Header):
            source = source.encode()
        if defects is not None:
            flaws = _encoded_word_flaws(source)
        decoded_flaws = {}
        output = ported_string(
            "".join(_header_text_chunks(source, decoded_flaws))
        )
        output.encode("utf-8")
    except (HeaderParseError, LookupError, UnicodeError, ValueError) as exc:
        if defects is not None:
            reason = "invalid-encoded-word"
            raw = str(header).encode("utf-8", "backslashreplace").decode()
            if isinstance(exc, PunycodeCharset):
                cause = "punycode-charset"
            elif isinstance(exc, InvalidCharsetName):
                cause = "invalid-charset-name"
            else:
                cause = type(exc).__name__
            detail = f"{reason}: {cause}; raw={header!r}"
            # The literal value is the evidence of the failure itself.
            flaws.pop(reason, None)
            defects.append(HeaderDiagnostic(reason, raw, detail, True))
            defects.extend(_flaw_diagnostics(flaws))
        # Return the whole literal value, never a decoded prefix plus the
        # original. Escape surrogates so JSON/CLI sinks remain usable.
        return (
            str(header)
            .encode("utf-8", "backslashreplace")
            .decode("utf-8")
            .strip()
        )
    if defects is not None:
        defects.extend(_flaw_diagnostics({**flaws, **decoded_flaws}))
    return output.strip()


def _flaw_diagnostics(flaws):
    """Turn found flaws into diagnostics of a value that was decoded."""
    return [
        HeaderDiagnostic(
            reason,
            raw.encode("utf-8", "backslashreplace").decode("utf-8"),
            f"{reason}; raw={raw!r}",
            False,
        )
        for reason, raw in flaws.items()
    ]


def _renumbered(pairs):
    """Give the sections of malformed parameters numbers to sort by.

    RFC 2231 section 3 numbers the sections of a continued parameter
    from 0, each number once.  A parameter is malformed, on every
    Python, when its sections come with and without a number
    (``name*`` next to ``name*1``), repeat a number, or come more than
    once without one.  ``email.utils.decode_params`` raises on the
    first before Python 3.13.18, 3.14.10 and 3.15.2, and sorts equal
    numbers by value before those versions.

    Such a parameter is read as those versions read it: its unnumbered
    sections are section 0, or are dropped when it has a section 0, and
    equal numbers keep the order of the header.  Its sections are then
    numbered again from 0, which every version sorts the same way.

    A number with more digits than ``int()`` converts belongs to no
    section: that parameter keeps its literal name.

    Args:
        pairs (list): ``(name, value)`` pairs of a parameter list.

    Returns:
        tuple: the pairs to decode and the decoded literal pairs, or
        None when no parameter of the list is malformed
    """
    decodable, literal, sections = [], [], {}
    for name, text in pairs:
        match = _SECTION.match(name) if "*" in name else None
        if not match:
            decodable.append((name, text))
            continue
        try:
            number = int(match["num"]) if match["num"] else None
        except ValueError:
            text = email.utils.quote(email.utils.unquote(text))
            literal.append((name, f'"{text}"'))
        else:
            found = sections.setdefault(match["name"], [])
            found.append((number, name, text))
    malformed = bool(literal)
    for base, found in sections.items():
        numbers = {number for number, _, _ in found}
        repeated = len(numbers) < len(found)
        mixed = None in numbers and len(numbers) > 1
        if not (repeated or mixed):
            decodable.extend((name, text) for _, name, text in found)
            continue
        malformed = True
        if 0 in numbers:
            found = [item for item in found if item[0] is not None]
        found.sort(key=lambda item: item[0] or 0)
        for number, (_, name, text) in enumerate(found):
            encoded = "*" if name.endswith("*") else ""
            decodable.append((f"{base}*{number}{encoded}", text))
    return (decodable, literal) if malformed else None


@functools.lru_cache(maxsize=_PARAMS_CACHE_SIZE)
def _read_params(value):
    """Split and decode the parameters of a header value.

    The same steps as ``Message._get_params_preserve()``, so a well
    formed list is read as the email package reads it.  A malformed
    one is repaired first by ``_renumbered()``.

    The split and the syntax of a section name are the undocumented
    ones of the email package: a second splitter would be a second
    interpretation of the neighbours of a malformed parameter.

    The cache spares the split, quadratic in some Python releases, to
    the accessors that read the same value one after the other.  It is
    no memo of a message: a value read again after eight others is
    split again, and ``MailParser`` empties the cache when a parse
    ends, so that no header of a message outlives its parser here.

    Args:
        value (str): value of a header that carries parameters.

    Returns:
        tuple: the ``(name, value)`` pairs as ``decode_params`` returns
        them, in a tuple, and whether the list is malformed
    """
    split = email.message._parseparam  # type: ignore[attr-defined]
    first, *pairs = (
        (name.strip(), text.strip())
        for name, _, text in (item.partition("=") for item in split(value))
    )
    repaired = _renumbered(pairs) if "*" in value else None
    if repaired is None:
        return tuple(email.utils.decode_params([first, *pairs])), False
    pairs, literal = repaired
    return tuple(email.utils.decode_params([first, *pairs]) + literal), True


def _decoded_boundary(part, failobj=None, *, defects=None):
    """Read a boundary whose charset may be unable to decode it.

    ``Message.get_boundary()`` decodes an RFC 2231 value with the
    charset the sender names and guards only against an unknown one,
    for which it returns the percent-decoded octets as Latin-1 text.
    The same text is returned here for a charset that refuses them.

    Args:
        part (RecoveringMessage): MIME part or metadata view.
        failobj: value returned when the part declares no boundary.
        defects: optional destination for raw parameter evidence.

    Returns:
        The boundary, or failobj.
    """
    missing = object()
    value = part.get_param("boundary", missing)
    if value is missing:
        return failobj
    try:
        _checked_param(value)
        return email.utils.collapse_rfc2231_value(value).rstrip()
    except _CHARSET_ERRORS:
        if defects is not None:
            defects.append(f"invalid-boundary-parameter: raw={value!r}")
        return email.utils.unquote(value[2]).rstrip()


class _DeclaredEmptyBoundary(str):
    """Empty boundary that a message declares: not a missing one.

    ``Generator._handle_multipart()`` tests the boundary for truth.  A
    false one it replaces with a boundary it invents, which it writes
    into the message with ``set_boundary()``.  This one is true: the
    generator writes the delimiters the message has, ``--`` and
    ``----``, and leaves the header as it is.
    """

    def __bool__(self):
        return True


@contextlib.contextmanager
def _keeping_empty_boundaries():
    """Have the generator write an empty boundary instead of replacing it.

    The pass runs in the frame of the caller: entering and leaving
    add no stack frame to it.
    """
    token = _FLATTENING.set(True)
    try:
        yield
    finally:
        _FLATTENING.reset(token)


class _TextHeader(email.header.Header):
    """``unknown-8bit`` Header whose ``str()`` is the text it was built from.

    ``Header.__str__()`` reads every surrogate of such a Header as an
    escaped octet and raises ``UnicodeEncodeError`` on one that is none.
    """

    def __init__(self, text: str, name: str):
        super().__init__(
            text, charset=email.charset.UNKNOWN8BIT, header_name=name
        )
        self._text = text

    def __str__(self):
        return self._text


# The line breaks the feed parser recognises (RFC 5322 section 2.2.3).
_LINE_BREAK_RE = re.compile(r"\r\n|\r|\n")
# The ASCII characters ``str.splitlines()`` breaks at that the feed
# parser does not.
_SPLITLINES_ONLY_RE = re.compile("[\x0b\x0c\x1c-\x1e]")


def _compat_lines(lines):
    """Return the lines of an ASCII value as ``Compat32`` writes them
    when it does not fold.

    ``email.header.Header`` drops one space that ends a line, except at
    the end of a single-line value, drops a continuation line that is
    nothing else, and appends a continuation line of other white space
    to the line before it.  Its cost is quadratic in the number of
    words of a line, which is why the lines are rebuilt here.

    Args:
        lines: lines of the value, split at CRLF, CR and LF.

    Returns:
        the lines to join with the line separator.
    """
    written = []
    for number, line in enumerate(lines):
        if (
            len(lines) > 1
            and line.endswith(" ")
            and not line.endswith(("  ", "\t "))
        ):
            line = line[:-1]
        if number == 0 or line and not line.isspace():
            written.append(line)
        elif line:
            written[-1] += line
    return written


def _skip_cfws(value, start):
    """Skip folding whitespace and nested comments, retaining errors."""
    depth = 0
    escaped = False
    error = None
    for index in range(start, len(value)):
        char = value[index]
        if escaped:
            escaped = False
        elif char == "(":
            depth += 1
        elif depth:
            if char == "\\":
                escaped = True
            elif char == ")":
                depth -= 1
            elif char == "\0":
                # Only obs-qp permits NUL (RFC 5322 section 4.1).
                error = "NUL in comment"
        elif char not in _FWS:
            return index, error
    return len(value), "unclosed comment" if depth else error


class _MediaType(NamedTuple):
    """Keep the original field separate from its MIME interpretation."""

    declared: str
    effective: str
    parameter_source: str
    error: str | None


def _parameter_comments(value):
    """Remove only structural comments, preserving token boundaries.

    Comments can contain quotes and semicolons. Quoted parameters
    can contain literal parentheses. Omit a parameter split inside
    a token rather than creating a boundary from separate fragments.
    """
    if "(" not in value:
        return value, None
    chunks = []
    fields = []
    broken = set()
    error = None
    start = index = 0
    quoted = discard = False
    while index <= len(value):
        at_end = index == len(value)
        char = value[index : index + 1]
        if at_end or (not quoted and char == ";"):
            chunks.append(value[start:index])
            field = "".join(chunks)
            # RFC 2231 sections are one value. Dropping only a bad
            # section would manufacture a different delimiter.
            key = field.partition("=")[0].strip().lower() if fields else ""
            section = _SECTION.match(key) if "*" in key else None
            family = section["name"] if section else None
            if discard and family:
                broken.add(family)
            fields.append((field, family, discard))
            chunks.clear()
            discard = False
            start = index + 1
        elif quoted and char == "\\":
            index = min(index + 2, len(value))
            continue
        elif char == '"':
            quoted = not quoted
        elif not quoted and char == "(":
            end, problem = _skip_cfws(value, index)
            error = error or problem
            before = value[start:index].rstrip(_FWS)
            after = value[end : end + 1]
            if before.endswith("="):
                split = after in ("", ";")
            else:
                split = bool(before) and after not in ("", ";", "=")
            if fields and split:
                error = error or "split parameter"
                discard = True
            chunks.extend((before, " "))
            start = index = end
            continue
        index += 1
    source = ";".join(
        text
        for text, family, bad in fields
        if not bad and family not in broken
    )
    return source, error


def _media_type(value: str) -> _MediaType:
    """Read two complete tokens, with RFC 2045 section 5.2 fallback."""
    source, error = _parameter_comments(value)
    name, slash, subtype = source.partition(";")[0].partition("/")
    name = name.strip(_FWS)
    subtype = subtype.strip(_FWS)
    effective = "text/plain"
    if not name:
        error = error or "missing type"
    elif not _MIME_TOKEN.fullmatch(name):
        error = error or "invalid type"
    elif not slash:
        error = error or "missing subtype"
    elif not subtype:
        # Preserve the existing empty-subtype diagnostic and recovery.
        effective = name.lower() + "/"
    elif not _MIME_TOKEN.fullmatch(subtype):
        error = error or "invalid subtype"
        # A damaged subtype need not hide an explicit multipart
        # boundary. Keep it unknown, as in RFC 2046 section 5.1.7.
        if name.lower() == "multipart" and "/" not in subtype:
            effective = "multipart/" + subtype.lower()
    else:
        effective = f"{name}/{subtype}".lower()
    return _MediaType(value, effective, source, error)


class _Disposition(NamedTuple):
    """Keep the original disposition, token and parameter source together."""

    declared: str
    token: str
    parameter_source: str
    error: str | None


def _disposition(value: str) -> _Disposition:
    """Parse one disposition without joining tokens across comments."""
    source, error = _parameter_comments(value)
    token = source.partition(";")[0].strip(_FWS)
    if not _MIME_TOKEN.fullmatch(token):
        error = error or "invalid token"
    return _Disposition(value, token.lower(), source, error)


class _TransferEncoding(NamedTuple):
    """The declaration and its interpretation for one MIME part."""

    declared: str
    mechanism: str
    error: str | None


_NO_ENCODING = _TransferEncoding("", "", None)


def _transfer_encoding(value: str) -> _TransferEncoding:
    """Read the first MIME mechanism and any syntax error in one pass.

    RFC 2045 sections 1 and 6.1 allow comments around a single token.
    Recover a complete leading token before stray text but never join
    fragments across comments or search inside one for a mechanism.
    """
    start, error = _skip_cfws(value, 0)
    token = _MIME_TOKEN.match(value, start)
    if token is None:
        return _TransferEncoding(value, "", error or "missing mechanism")
    # A non-ASCII suffix is not a MIME token separator.
    if token.end() < len(value) and not value[token.end()].isascii():
        return _TransferEncoding(value, "", "invalid mechanism")
    end, trailing = _skip_cfws(value, token.end())
    if end != len(value):
        trailing = "text after the mechanism"
    return _TransferEncoding(value, token.group().lower(), error or trailing)


def spurious_encoding_defect(part, defect):
    """Check the identity encoding required by RFC 2045 section 6.4.

    Args:
        part: message being parsed or supplied by the caller.
        defect: defect reported by the email package.

    Returns:
        True for a valid identity mechanism surrounded by comments
        or folding whitespace, which the feed parser does not strip.
    """
    if not isinstance(
        defect, email.errors.InvalidMultipartContentTransferEncodingDefect
    ):
        return False
    view = RecoveringMessage.reading(part)
    encoding = view.transfer_encoding()
    return encoding.error is None and encoding.mechanism in (
        "7bit",
        "8bit",
        "binary",
    )


class RecoveringPolicy(Compat32):
    """``compat32`` whose fetched headers never refuse a lone surrogate.

    ``Compat32.header_fetch_parse()`` wraps a str value holding surrogates
    in an ``unknown-8bit`` ``Header``, whose ``str()`` and ``encode()``
    read every surrogate as an escaped octet and raise
    ``UnicodeEncodeError`` on a surrogate outside U+DC80..U+DCFF, or on a
    non-ASCII character next to one.  Only a str given to
    ``parse_from_string()`` can hold either.  The email package calls
    ``str()`` on the fetched value itself, in ``get_content_type()``
    while it parses and in ``get_payload()`` and ``get_params()`` while
    it reads, where no caller can catch it.  Such a value is fetched as a
    Header whose ``str()`` is the text, so the surrogate stays visible
    evidence; its ``encode()`` still raises, which the flattening
    fallback of ``as_string_safe()`` handles as before.  Every message
    the parser builds carries ``RECOVERING_POLICY``, so that the parts of
    one message share the policy object ``_refusing_parts()`` compares.
    """

    def handle_defect(self, obj, defect):
        """Record a feed parser defect unless it misread a valid CTE.

        Args:
            obj: message to which the defect applies.
            defect: defect reported by the email package.
        """
        if spurious_encoding_defect(obj, defect):
            return
        super().handle_defect(obj, defect)

    def header_fetch_parse(self, name, value):
        header = super().header_fetch_parse(name, value)
        if isinstance(header, email.header.Header) and isinstance(value, str):
            try:
                value.encode("ascii", "surrogateescape")
            except UnicodeEncodeError:
                return _TextHeader(value, name)
        return header

    def fold(self, name, value):
        """Write a str value as it is stored, where ``Compat32`` is slow.

        ``Compat32`` builds an ``email.header.Header`` from the value
        and encodes it.  Without a line length limit (the flattening of
        an attached container, ``as_string()``) that is quadratic in the
        length of the value, and a non-ASCII value comes out as encoded
        words the sender did not send.  A value is written as stored
        when it is non-ASCII, when no line length limit applies or when
        it holds a character ``str.splitlines()`` breaks at and the feed
        parser does not (form feed, U+001C..U+001E): the line breaks the
        parser recognises (CRLF, CR, LF) are replaced by the line
        separator of the policy, and nothing else is a break.  Without a
        limit an ASCII value keeps what ``Compat32`` does to it besides
        folding: see ``_compat_lines()``.  With a limit, an ASCII value
        is folded by ``Compat32`` as before.  A ``Header`` object goes
        through ``Compat32``.  A line break that is not followed by
        white space cannot be stored by the parser, but a caller-built
        message holds one: the line becomes a continuation of the value
        (a space is put in front of it), so that it is never a header
        of its own, a blank line or a delimiter.

        Args:
            name: header name.
            value: stored header value.

        Returns:
            The folded header, line separator included.
        """
        if not isinstance(value, str):
            return super().fold(name, value)
        ascii_value = value.isascii() and not _SPLITLINES_ONLY_RE.search(value)
        lines = _LINE_BREAK_RE.split(value)
        if any(line[:1] not in (" ", "\t") for line in lines[1:]):
            lines[1:] = [
                line if line[:1] in (" ", "\t") else f" {line}"
                for line in lines[1:]
            ]
            value = "\n".join(lines)
        if ascii_value and self.max_line_length:
            return super().fold(name, value)
        if ascii_value:
            lines = _compat_lines(lines)
        return f"{name}: {self.linesep.join(lines)}{self.linesep}"

    def fold_binary(self, name, value):
        """Write a str value as ``fold()`` does, as UTF-8 octets.

        A message parsed from bytes holds its 8-bit octets as surrogate
        escapes, which become the wire octets again; a str parsed with
        real text gives the UTF-8 octets.  A lone surrogate outside the
        escape range raises ``UnicodeEncodeError``, which refuses the
        pass as it did.
        """
        if not isinstance(value, str):
            return super().fold_binary(name, value)
        return self.fold(name, value).encode("utf-8", "surrogateescape")


RECOVERING_POLICY = RecoveringPolicy()


class _RawPolicy(Compat32):
    """``compat32`` that fetches a header value exactly as stored."""

    def header_fetch_parse(self, name, value):
        return value


_RAW_POLICY = _RawPolicy()
_REPLACEMENT = "\ufffd"
_ESCAPES_RE = re.compile("[\udc80-\udcff]")


def text_items(part):
    """Yield the header fields of a part with every value as text.

    A part of the caller can store an ``email.header.Header`` where the
    feed parser stores a str; the readers of raw values take text.

    Args:
        part (email.message.Message): the part to read

    Yields:
        tuple: (name, ``stored_text()`` of the stored value), in order
    """
    for name, value in part.raw_items():
        yield name, stored_text(value)


def fetch_header(policy, name, raw):
    """Fetch one header value through ``policy`` without raising.

    Only a message of the caller can hold a value that its policy
    refuses: a lone surrogate, either when the value is fetched
    (``email.policy.default``) or in the ``str()`` of the fetched value
    (``compat32``, which defers the error to the reader), or a header
    the header registry cannot parse (``From: "`` raises ``IndexError``
    from the stdlib).  The policy is the caller's code, so whatever it
    raises, the value is fetched through ``RECOVERING_POLICY`` instead:
    the text stays visible and no reader of the value raises.

    Args:
        policy (email.policy.Policy): policy of the message
        name (string): header name
        raw (string): raw header value as stored in the message

    Returns:
        the value as ``policy`` fetches it, or as ``RECOVERING_POLICY``
        fetches it when ``policy`` refuses it; the text of it when that
        is an ``email.header.Header``, through ``stored_text()``
    """
    try:
        value = policy.header_fetch_parse(name, raw)
        str(value)
    except Exception:
        value = RECOVERING_POLICY.header_fetch_parse(name, raw)
    if isinstance(value, email.header.Header):
        # A caller stores a Header where the parser stores a str.
        return stored_text(value)
    return value


class RecoveringMessage(Message):
    """Message whose parameters the email package can always use.

    The email package reads parameters on its own: ``get_boundary()``
    while it parses a multipart, ``get_boundary()``, ``get_param()`` and
    ``get_payload()`` while it flattens one.  No caller can catch what
    they raise there on an RFC 2231 value, so every message the parser
    builds is of this class.  A well formed value is read as
    ``Message`` reads it, a malformed one as ``Message`` of Python
    3.13.18, 3.14.10 and 3.15.2 reads it; it is diagnosed by
    ``mime_header_view()`` and ``mime_boundary()``, never recorded on
    the message.
    """

    # Set only on the short-lived metadata view, never on the source.
    ambiguous_disposition = False

    @classmethod
    def reading(cls, part):
        """Return a message of this class that reads like a part.

        The email package calls ``str()`` on the value of a header it
        reads. A policy of the caller can make that raise for a lone
        surrogate, so a part of the caller is read through a copy that
        carries ``RECOVERING_POLICY``, never through the part.

        Args:
            part (email.message.Message): a part of any message class.

        Returns:
            RecoveringMessage: the part itself, or for a plain message
            of the caller a copy of the MIME metadata headers,
            with its default type and a
            reference to its payload. The part is not changed.
        """
        if isinstance(part, cls):
            return part
        return cls._reading_copy(part)

    @classmethod
    def flattening_copy(cls, part):
        """Return a copy of a subtree that the generator can flatten.

        The generator reads parameters of the parts it writes, and
        stores the boundary it invents for an empty one with
        ``set_boundary()``.  Run on a plain message of the caller it can
        raise out of the stdlib, and it rewrites the caller's header.
        The copy is made of this class under ``RECOVERING_POLICY``: the
        headers are copied as they are, the default type, preamble and
        epilogue too, a leaf shares its payload and a container gets a
        new list of converted sub-parts.  No part of the caller is
        changed.

        The conversion is iterative, because the nesting depth is chosen
        by the sender, and visits each part once: its cost is the order
        of the flattening pass that follows, never a new amplification.

        Args:
            part (email.message.Message): root of the subtree.

        Returns:
            RecoveringMessage: the part itself when it is of this class,
            otherwise the root of the converted copy.
        """
        if isinstance(part, cls):
            return part
        root = cls._copy(part)
        stack = [(part, root)]
        while stack:
            source, copy = stack.pop()
            payload = source._payload  # type: ignore[attr-defined]
            if not isinstance(payload, list):
                continue
            children = [(child, cls._copy(child)) for child in payload]
            copy._payload = [  # type: ignore[attr-defined]
                child_copy for _, child_copy in children
            ]
            stack.extend(children)
        return root

    @classmethod
    def _reading_copy(cls, part):
        """Return a copy of the headers a reader needs, sharing the payload."""
        return cls._copy(part, _READING_HEADERS)

    @classmethod
    def _copy(cls, part, names=None):
        """Copy a part under ``RECOVERING_POLICY``, sharing its payload.

        Args:
            part (email.message.Message): the part to copy.
            names: lowercase names of the headers to keep, or None for
                every header.
        """
        copy = cls(policy=RECOVERING_POLICY)
        copy.set_default_type(part.get_default_type())
        copy._headers = [  # type: ignore[attr-defined]
            (name, value)
            for name, value in part.raw_items()
            if names is None or name.lower() in names
        ]
        copy._payload = part._payload  # type: ignore[attr-defined]
        copy.preamble = part.preamble
        copy.epilogue = part.epilogue
        return copy

    _type_cache: _MediaType | None = None

    def _current_type(self, value):
        """Share a scan until the caller changes the declaration."""
        cached = self._type_cache
        if cached is None or cached.declared != value:
            cached = self._type_cache = _media_type(value)
        return cached

    def get_content_type(self):
        """Return the effective type, retaining the stored declaration.

        The feed parser asks this before reading children. An absent
        field keeps the default it set for a digest child.
        """
        value = self.get("content-type")
        if value is None:
            return self.get_default_type()
        return self._current_type(stored_text(value)).effective

    _disposition_cache: _Disposition | None = None

    def _current_disposition(self, value):
        """Share the first field's scan until its text changes."""
        cached = self._disposition_cache
        if cached is None or cached.declared != value:
            cached = self._disposition_cache = _disposition(value)
        return cached

    def get_content_disposition(self):
        """Return the first disposition token without MIME comments."""
        value = self.get("content-disposition")
        if value is None:
            return None
        return self._current_disposition(stored_text(value)).token

    def _get_params_preserve(self, failobj, header):
        # Not public, but the one method every parameter accessor of
        # Message reads through, on every supported Python.
        missing = object()
        value = self.get(header, missing)
        if value is missing:
            return failobj
        source = stored_text(value)
        if header.lower() == "content-type":
            source = self._current_type(source).parameter_source
        elif header.lower() == "content-disposition":
            source = self._current_disposition(source).parameter_source
        return list(_read_params(source)[0])

    def get_boundary(self, failobj=None):
        """Return the boundary, also when its charset cannot decode it.

        While ``as_string_safe()`` flattens the message, an empty
        boundary, and the missing one of a multipart whose payload is
        a list (only a message of the caller holds one), is returned as
        a string that is true: the generator would otherwise invent a
        random boundary and store it in the header of the part, and the
        text would differ on every read.  The
        octets of a non-ASCII boundary are kept in every pass, as the
        header is written as stored (see ``RecoveringPolicy.fold()``),
        so that the delimiters are the ones of the header and of the
        body, and the pass over the bytes can write them; the same
        read splits the message alike for the bytes and the str entry
        points (see ``_octet_boundary()``).

        Args:
            failobj: value returned when the part declares no boundary.

        Returns:
            The boundary, or failobj.
        """
        boundary = _decoded_boundary(self, failobj)
        if boundary and _REPLACEMENT in boundary:
            boundary = self._octet_boundary(boundary)
        if _FLATTENING.get() and (boundary == "" or self._is_boundaryless()):
            return _DeclaredEmptyBoundary()
        return boundary

    def _is_boundaryless(self):
        """Tell whether this is a multipart of parts with no boundary.

        Returns:
            bool: True for a ``multipart/*`` part whose payload is a
            list of sub-parts and whose Content-Type has no boundary
            parameter (RFC 2046 section 5.1.1 requires one).
        """
        return (
            isinstance(self._payload, list)  # type: ignore[attr-defined]
            and self.get_content_maintype() == "multipart"
            and self.get_param("boundary") is None
        )

    def _octet_boundary(self, boundary):
        """Return the boundary with the octets the fetched header lost.

        ``BytesParser`` stores 8-bit octets as surrogate escapes, in the
        header and in the body alike.  ``compat32`` fetches such a
        header as an ``unknown-8bit`` Header whose ``str()`` replaces
        every escape with U+FFFD, so the delimiter ``--`` + boundary
        would never match a line of the body, which keeps its escapes:
        the parts behind it would stay hidden from the bytes entry point
        only.  The first Content-Type is read again as stored, with the
        parameter code of the fetched one, so that both entry points
        split the message in the same places.

        Args:
            boundary: what the fetched header yields, holding U+FFFD.

        Returns:
            The boundary read from the stored value when that holds
            surrogate escapes, otherwise ``boundary``.
        """
        stored = self._stored_content_type()
        if stored is None:
            return boundary
        return _decoded_boundary(stored)

    def _stored_content_type(self):
        """Return the first Content-Type as stored, when it holds escapes.

        Returns:
            A message whose only header is the first Content-Type, read
            without the fetch that turns each surrogate escape into
            U+FFFD, or None when there is none or it holds no escape.
        """
        for name, raw in self._headers:  # type: ignore[attr-defined]
            if name.lower() == "content-type":
                break
        else:
            return None
        if not isinstance(raw, str) or not _ESCAPES_RE.search(raw):
            return None
        stored = RecoveringMessage(policy=_RAW_POLICY)
        stored["Content-Type"] = raw
        return stored

    def get_content_charset(self, failobj=None):
        """Return the charset, refusing an ill-formed name.

        ``Message`` hands the name to the codec registry, which reads
        ``utf-8\u00e9`` as ``utf-8`` and, from Python 3.15, warns about
        a non-ASCII name.  A name outside RFC 2978 section 2.3, written
        directly or as the RFC 2231 charset of the parameter or decoded
        from it, is refused as a charset that names no codec.

        Args:
            failobj: value returned when there is no readable charset.

        Returns:
            The lowercased charset name, or failobj.

        Raises:
            InvalidCharsetName: if the declared name is ill formed.
        """
        value = self.get_param("charset")
        if value is None:
            return failobj
        if isinstance(value, tuple):
            # RFC 2231: the text is decoded with the charset it names.
            _checked_param(value)
            octets = value[2].encode("raw-unicode-escape")
            try:
                value = str(octets, value[0] or "us-ascii")
            except (LookupError, UnicodeError):
                value = value[2]
            if not value.isascii():
                # Nothing was declared that can be read: as ``Message``.
                return failobj
        return checked_charset(value).lower()

    def get_filename(self, failobj=None):
        """Return the filename, refusing an ill-formed RFC 2231 charset.

        Args:
            failobj: value returned when there is no filename.

        Returns:
            The filename, or failobj.

        Raises:
            InvalidCharsetName: if the parameter names an ill-formed
                charset.
        """
        value = self.get_param("filename", None, "content-disposition")
        if value is None:
            value = self.get_param("name", None, "content-type")
        if value is None:
            return failobj
        _checked_param(value)
        return email.utils.collapse_rfc2231_value(value).strip()

    _encoding_cache: _TransferEncoding | None = None

    def transfer_encoding(self) -> _TransferEncoding:
        """Return the first mechanism and its syntax diagnostic.

        The metadata, body and attachment readers share one scan per
        part. Check the current value because callers can edit headers.
        The cache belongs to this part only.
        """
        declared = self.get(_CTE)
        if declared is None:
            return _NO_ENCODING
        value = stored_text(declared)
        cached = self._encoding_cache
        if cached is None or cached.declared != value:
            cached = self._encoding_cache = _transfer_encoding(value)
        return cached

    def _decoding_view(self):
        """Give the stdlib the mechanism alone, keeping the raw header."""
        encoding = self.transfer_encoding()
        if encoding.declared == encoding.mechanism:
            return self
        copy = self._reading_copy(self)
        del copy[_CTE]
        copy[_CTE] = encoding.mechanism
        # Preserve decode defects and let lazy size reads discard them.
        copy.defects = self.defects
        return copy

    def _ascii_payload(self):
        """Read wire text without applying a sender-supplied charset."""
        text = self._payload  # type: ignore[attr-defined]
        if text is None:
            return ""
        if text.isascii():
            return text
        try:
            return text.encode("ascii", "surrogateescape").decode(
                "ascii", "replace"
            )
        except UnicodeEncodeError:
            return text

    def get_payload(  # type: ignore[override]
        self, i=None, decode=False
    ) -> Any:
        """Return the payload, also for an RFC 2231 charset or a surrogate.

        Up to Python 3.11 the text of an 8-bit payload is decoded with
        what ``get_param()`` returns, a tuple for an RFC 2231 charset:
        ``TypeError``.  Later versions use ``get_content_charset()``.

        Up to Python 3.10 a str payload is encoded with
        ``surrogateescape``, which raises ``UnicodeEncodeError`` on a
        surrogate that stands for no octet, or on a non-ASCII character
        next to one; only a str given to ``parse_from_string()`` can
        hold either.  Later versions fall back to ``raw-unicode-escape``,
        and the body is read here as they read it.

        Args:
            i: index of a sub-part.
            decode: decode the transfer encoding.

        Returns:
            The payload, as ``Message.get_payload()`` returns it.
        """
        # A caller-built leaf can lack a payload. Only that case
        # denotes an empty file before transfer decoding.
        if decode and i is None and self._payload is None:  # type: ignore[attr-defined]
            return b""
        if not decode and i is None and self._ill_formed_charset():
            return self._ascii_payload()
        try:
            view = self._decoding_view() if decode and i is None else self
            return Message.get_payload(view, i, decode)
        except UnicodeEncodeError:  # pragma: no cover - Python 3.9, 3.10
            payload = self._payload  # type: ignore[attr-defined]
            if i is not None or not isinstance(payload, str):
                raise
            if not decode:
                # Later releases return the text as it is.
                return payload
            copy = self._reading_copy(self)
            copy._payload = (  # type: ignore[attr-defined]
                payload.encode("raw-unicode-escape").decode(
                    "ascii", "surrogateescape"
                )
            )
            return copy.get_payload(i, decode)
        except binascii.Error:  # pragma: no cover - Python 3.9, 3.10
            payload = self._payload  # type: ignore[attr-defined]
            if i is not None or not decode or not isinstance(payload, str):
                raise
            # ``uu.decode()`` raises this for an illegal character, which
            # ``Message`` does not catch before 3.11. Later releases return
            # the body as it is, as for a ``uu.Error``.
            try:
                return payload.encode("ascii", "surrogateescape")
            except UnicodeEncodeError:
                return payload.encode("raw-unicode-escape")
        except TypeError:
            if i is not None or decode:
                raise
            payload = self._payload  # type: ignore[attr-defined]
            octets = payload.encode("ascii", "surrogateescape")
            try:
                charset = self.get_content_charset("ascii")
                return octets.decode(charset, "replace")
            except LookupError:
                return octets.decode("ascii", "replace")

    def _ill_formed_charset(self):
        """Tell whether a text body is read with an ill-formed charset.

        Only a str payload holding surrogate escapes is decoded with the
        charset parameter when it is read; every other body is not.

        Returns:
            bool: True when ``get_payload()`` would look the name up
        """
        payload = self._payload  # type: ignore[attr-defined]
        if not isinstance(payload, str) or payload.isascii():
            return False
        try:
            self.get_content_charset()
        except InvalidCharsetName:
            return True
        return False

    def set_payload(self, payload, charset=None):
        """Set the payload, also for an RFC 2231 charset.

        The generator passes the charset ``get_param()`` returned to the
        copy of a part with an 8-bit body.  ``Message.set_payload()``
        needs the name of the codec, which is the charset of that copy.

        ``punycode`` is refused as a charset that names no codec: its
        encoder costs the length of the text times its distinct code
        points (RFC 3492 is no text transfer encoding), which a sender
        chooses.  ``as_string_safe()`` then writes the octets as they
        are, without encoding.

        Args:
            payload: the new payload.
            charset: a charset, its name, or its RFC 2231 tuple.

        Raises:
            LookupError: if the tuple names no codec, the name is ill
                formed (RFC 2978 section 2.3), or the codec is
                ``punycode``.
        """
        if isinstance(charset, tuple):
            charset = self.get_content_charset()
            if charset is None:
                # Without a charset the payload would be stored as it
                # is, and written with an empty transfer encoding.
                raise LookupError("RFC 2231 charset is not a codec name")
        if isinstance(charset, str):
            checked_charset(charset)
        super().set_payload(payload, charset)


class BytesMessage(RecoveringMessage):
    """Message parsed from octets: its body lines hold surrogate escapes.

    ``BytesParser`` stores each 8-bit octet of the body as a surrogate
    escape (U+DC80..U+DCFF), so the delimiter ``--`` + boundary matches
    a line only when the boundary is written the same way.  Every part
    of a message built by ``parse_from_bytes()`` and ``parse_from_file()``
    is of this class, so that all of them read the boundary alike; the
    parts of a str message are of ``RecoveringMessage``.
    """

    def get_boundary(self, failobj=None):
        """Return the boundary as the lines of the body spell it.

        An RFC 2231 boundary (``boundary*=iso-8859-1''%E9``) is decoded
        by ``Message`` with the charset the sender names, which turns
        the wire octets of a delimiter into text the escaped body lines
        never match: the parts behind it stayed hidden from the bytes
        entry point only.  The percent-decoded octets are returned as
        ``octets.decode("ascii", "surrogateescape")``, which is what
        the body lines hold, and re-encodes to the octets of the wire.
        ``mime_boundary()`` still reports the declared value.  Trailing
        white space is stripped as the text path strips it (see
        ``_without_trailing_space()``).  A boundary that is empty as text
        (``boundary*=utf-8''``, ``boundary*=utf-7''+ACA-``) keeps the
        value of the parent, which is the declared empty boundary the
        generator must not replace with an invented one, and whose
        delimiter is ``--`` whatever its octets are.

        Args:
            failobj: value returned when the part declares no boundary.

        Returns:
            The boundary, or failobj.
        """
        boundary = super().get_boundary(failobj)
        if not boundary or boundary == "":
            # Missing, or declared empty: ``_DeclaredEmptyBoundary`` is
            # true and equals ``""``. The octets of a boundary that is
            # empty as text (``utf-7''+ACA-``) are no delimiter of it.
            return boundary
        declared = self.get_param("boundary")
        if isinstance(declared, tuple) and _REPLACEMENT in declared[2]:
            stored = self._stored_content_type()
            if stored is not None:
                declared = stored.get_param("boundary")
        if not isinstance(declared, tuple):
            return boundary
        try:
            octets = declared[2].encode("latin-1", "surrogateescape")
        except UnicodeEncodeError:
            return boundary
        octets = _without_trailing_space(octets, declared[0])
        return octets.decode("ascii", "surrogateescape")


def boundary_codec(charset):
    """Name the codec that reads the octets of an RFC 2231 boundary.

    The decision of ``_decoded_boundary()`` (str entry point), taken
    once for the octet path of ``BytesMessage`` too, so that both read
    the same text. ``Message`` reads a boundary that declares no
    charset as ``us-ascii``, and one whose charset names no codec
    as Latin-1 text: the empty name, a name outside RFC 2978 section
    2.3 (which the codec registry would fold into another name),
    punycode and an unknown name.

    Args:
        charset (str): the declared charset, None when it is absent.

    Returns:
        str: ``us-ascii`` for None, the charset when it is a codec,
        otherwise ``latin-1``.
    """
    if charset is None:
        return "us-ascii"
    try:
        codecs.lookup(checked_charset(charset))
    except LookupError:
        return "latin-1"
    return charset


def _without_trailing_space(octets, charset):
    """Strip from octets what the text path strips from their text.

    ``_decoded_boundary()`` decodes the octets with the declared charset
    (Latin-1 when that charset refuses them) and calls ``str.rstrip()``,
    which removes Unicode white space (U+00A0, U+0085, U+2003,
    U+3000).  The same suffix, encoded again, is cut from the octets,
    so that both entry points name one delimiter.  A suffix that does
    not encode again or does not end the octets (a codec that does not
    round-trip) leaves ASCII white space as the only thing stripped.

    Args:
        octets (bytes): the percent-decoded octets of the boundary.
        charset (str): the charset the sender declares, or empty.

    Returns:
        bytes: the octets without the trailing white space.
    """
    charset = boundary_codec(charset)
    try:
        text = octets.decode(charset, "replace")
    except (LookupError, ValueError):
        # A codec that does not decode text (``rot13``, ``hex``,
        # ``undefined``).
        charset = "latin-1"
        text = octets.decode(charset)
    suffix = text[len(text.rstrip()) :]
    if not suffix:
        return octets
    try:
        tail = suffix.encode(charset)
    except (UnicodeEncodeError, LookupError, ValueError):
        return octets.rstrip()
    if octets.endswith(tail):
        return octets[: -len(tail)]
    return octets.rstrip()


def mime_header_view(part: Message) -> tuple[RecoveringMessage, list[str]]:
    """Return a UTF-8 MIME metadata view without changing the raw part.

    Args:
        part: original MIME part, retaining raw headers and payload.

    Returns:
        A header-only compat32 message and descriptions of invalid UTF-8
        metadata, including each header occurrence and its raw octets.
        Invalid bytes appear as replacement characters in the display
        view; exact evidence remains in the descriptions and original.
        Invalid or repeated types, dispositions, transfer encodings
        and malformed continuations include the header value.
    """
    view = RecoveringMessage()
    view.set_default_type(part.get_default_type())
    if isinstance(part, RecoveringMessage):
        # Reuse the feed parser's scan only for identical text.
        view._type_cache = part._type_cache
    defects = []
    occurrences: Counter[str] = Counter()
    for name, raw in part.raw_items():
        header = name.lower()
        if header not in _READING_HEADERS:
            continue
        occurrence = occurrences[header]
        occurrences[header] += 1
        value = stored_text(raw)
        try:
            octets = value.encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:
            # A direct string caller can supply non-octet surrogates.
            evidence = value.encode("utf-8", "backslashreplace").decode()
            value = re.sub(r"[\ud800-\udfff]", "\ufffd", value)
        else:
            try:
                value = octets.decode("utf-8")
            except UnicodeDecodeError:
                evidence = octets.decode("ascii", "backslashreplace")
                value = octets.decode("utf-8", "replace")
            else:
                evidence = None
        if evidence is not None:
            defects.append(
                f"{header}[{occurrence}]: invalid UTF-8; raw={evidence!r}"
            )
        view[name] = value
        source = value
        reasons = []
        if header == "content-type":
            if occurrence:
                reasons.append("duplicate-content-type")
                media = _media_type(value)
            else:
                media = view._current_type(value)
            source = media.parameter_source
            if media.effective.endswith("/"):
                reasons.append("empty-subtype")
            if media.error:
                reasons.append(f"invalid-media-type: {media.error}")
        elif header == "content-disposition":
            if occurrence:
                view.ambiguous_disposition = True
                reasons.append("duplicate-content-disposition")
                disposition = _disposition(value)
            else:
                reader = part if isinstance(part, RecoveringMessage) else view
                disposition = reader._current_disposition(value)
                view._disposition_cache = disposition
            source = disposition.parameter_source
            if disposition.error:
                view.ambiguous_disposition = True
                reasons.append(
                    f"invalid-content-disposition: {disposition.error}"
                )
        elif header == _CTE:
            if occurrence:
                reasons.append("duplicate-transfer-encoding")
                encoding = _transfer_encoding(value)
            else:
                encoding = RecoveringMessage.reading(part).transfer_encoding()
            if encoding.error:
                reasons.append(f"invalid-transfer-encoding: {encoding.error}")
        if reasons:
            defects.append(
                f"{header}[{occurrence}]: {', '.join(reasons)}; "
                f"raw={evidence if evidence is not None else value!r}"
            )
        if occurrence or header not in _PARAMETER_HEADERS:
            continue
        if _read_params(source)[1]:
            defects.append(
                f"{header}[0]: invalid-parameter-continuation; raw={value!r}"
            )
    return view, defects


def mime_filename(part, *, defects=None):
    """Read a filename while retaining malformed RFC 2231 charset evidence.

    Args:
        part: MIME part or metadata view.
        defects: optional destination for charset recovery diagnostics.

    Returns:
        The filename, its literal parameter text on failure, or None.
    """
    part = RecoveringMessage.reading(part)
    try:
        return part.get_filename()
    except _CHARSET_ERRORS:
        value = part.get_param("filename", header="content-disposition")
        if value is None:
            value = part.get_param("name", header="content-type")
        if defects is not None:
            defects.append(
                f"invalid-filename-charset: raw parameter={value!r}",
            )
        if isinstance(value, tuple):
            return email.utils.unquote(value[2])
        return value


_BOUNDARY_MAX_LENGTH = 70


def _boundary_violations(declared):
    """Name how a boundary breaks the ``boundary`` grammar of RFC 2046.

    Section 5.1.1 allows 1 to 70 ``bchars`` (DIGIT, ALPHA, ``'()+_,-./:=?``
    and space) and forbids a trailing space.  Parameter syntax (RFC 2045
    section 5.1, RFC 2231) is not checked here: the value is the one
    the sender declared, quoting and encoding removed.  One linear pass.

    Args:
        declared: boundary text with its trailing whitespace, which
            ``Message.get_boundary()`` strips.

    Returns:
        The violated rules, in a fixed order; empty when it conforms.
    """
    violations = []
    if BOUNDARY_NOT_BCHARS_RE.search(declared):
        violations.append("characters outside RFC 2046 bchars")
    if len(declared.rstrip()) > _BOUNDARY_MAX_LENGTH:
        violations.append("longer than 70 characters")
    if declared.endswith(" "):
        violations.append("trailing space")
    return violations


def _declared_boundary(part, boundary):
    """Return the boundary text as declared, trailing whitespace kept.

    Args:
        part: MIME part or metadata view.
        boundary: what ``_decoded_boundary()`` read, the value for a
            charset that refuses the octets.

    Returns:
        The decoded parameter, or boundary when it cannot be decoded.
    """
    declared = part.get_param("boundary")
    if not isinstance(declared, tuple):
        return declared
    try:
        _checked_param(declared)
        return email.utils.collapse_rfc2231_value(declared)
    except _CHARSET_ERRORS:
        return boundary


def mime_boundary(part, *, defects=None, container=False):
    """Read a multipart boundary as text that is safe to serialize.

    An RFC 2231 boundary is decoded with the charset the sender names, and
    some codecs (``utf-7``, ``unicode_escape``) produce lone surrogates:
    a value that is not Unicode text and breaks UTF-8 JSON and CLI sinks.
    An empty boundary is returned as it is and reported as a defect, and
    so is one outside the grammar of RFC 2046 section 5.1.1, which the
    str and bytes entry points split differently.

    Args:
        part: MIME part or metadata view.
        defects: optional destination for the diagnostics.
        container: True when the part holds a list of sub-parts, which
            makes a missing boundary a defect (a str payload is the
            stdlib's own recovery and keeps its parser defect).

    Returns:
        The boundary, with any surrogate shown as a ``\\udXXX`` escape,
        its percent-decoded octets as Latin-1 text when the charset
        cannot decode them, or None when the part declares none.
    """
    part = RecoveringMessage.reading(part)
    boundary = _decoded_boundary(part, defects=defects)
    if boundary is None and container and defects is not None:
        # RFC 2046 section 5.1.1: a multipart has a boundary parameter.
        defects.append("invalid-boundary-parameter: missing")
    elif boundary == "" and defects is not None:
        # RFC 2046 section 5.1.1: a boundary is 1 to 70 characters.
        raw = part.get_param("boundary")
        defects.append(f"invalid-boundary-parameter: empty; raw={raw!r}")
    elif boundary and defects is not None:
        declared = _declared_boundary(part, boundary)
        violations = _boundary_violations(declared)
        if violations:
            # One defect that names every rule: the declared value is
            # attacker-sized and is quoted once, not once per rule.
            defects.append(
                "invalid-boundary-parameter: "
                f"{', '.join(violations)}; raw={declared!r}"
            )
    if boundary is None or boundary.isascii():
        return boundary
    escaped = boundary.encode("utf-8", "backslashreplace").decode("utf-8")
    if escaped != boundary and defects is not None:
        defects.append(f"invalid-boundary-parameter: decoded={escaped!r}")
    return escaped


def mime_charset(part, failobj=None, *, defects=None):
    """Read a MIME charset without crashing on a malformed encoded parameter.

    Args:
        part: MIME part or metadata view.
        failobj: value used when the encoded charset cannot be read.
        defects: optional destination for raw parameter evidence.

    Returns:
        The charset name or failobj after an explicitly diagnosed failure.
    """
    part = RecoveringMessage.reading(part)
    try:
        return part.get_content_charset(failobj)
    except _CHARSET_ERRORS:
        if defects is not None:
            value = part.get_param("charset")
            defects.append(f"invalid-charset-parameter: raw={value!r}")
        return failobj


def ported_open(file_):
    """Open a file with UTF-8 encoding and ignore errors.

    Args:
        file_: path to the file to open

    Returns:
        file object
    """
    return open(file_, encoding="utf-8", errors="ignore")


def find_between(text, first_token, last_token):
    try:
        start = text.index(first_token) + len(first_token)
        end = text.index(last_token, start)
        return text[start:end].strip()
    except ValueError:
        return


def fingerprints(data):
    """
    This function return the fingerprints of data.

    Args:
        data (string): raw data

    Returns:
        namedtuple: fingerprints md5, sha1, sha256, sha512
    """

    hashes = namedtuple("Hashes", "md5 sha1 sha256 sha512")

    if not isinstance(data, bytes):
        data = data.encode("utf-8")

    # md5
    md5 = hashlib.md5()
    md5.update(data)
    md5 = md5.hexdigest()

    # sha1
    sha1 = hashlib.sha1()
    sha1.update(data)
    sha1 = sha1.hexdigest()

    # sha256
    sha256 = hashlib.sha256()
    sha256.update(data)
    sha256 = sha256.hexdigest()

    # sha512
    sha512 = hashlib.sha512()
    sha512.update(data)
    sha512 = sha512.hexdigest()

    return hashes(md5, sha1, sha256, sha512)


def _safe_remove(path):
    """
    Remove a file, ignoring the error if it is already gone.

    Used to clean up a temporary conversion file on failure paths so a
    malformed or unconvertible Outlook message cannot slowly fill the
    filesystem with orphaned temp files.

    Args:
        path (str): filesystem path to remove
    """
    try:
        os.remove(path)
    except OSError:
        log.debug("Could not remove temp file %r", path)


def _new_outlook_tempfile():
    """
    Create an empty temporary file to hold a converted Outlook email.

    The OS-level file handle is closed immediately; callers write to the
    returned path with their own handle (a subprocess ``--outfile`` for
    ``msgconvert`` or a plain ``open`` for the pure-Python backend).

    Returns:
        str: path of the new temporary ``.eml`` file
    """
    handle, path = tempfile.mkstemp(prefix="outlook_")
    os.close(handle)
    return path


def _restore_outlook_subject(msg, eml):
    """Undo only spaces added at RFC 2047 §6.2 encoded-word folds."""
    current = eml.get("Subject")
    if not current or not msg.headerText:
        return
    subjects = msg.header.get_all("Subject", [])
    if len(subjects) != 1 or len(eml.get_all("Subject")) != 1:
        return
    raw = subjects[0]
    parts = re.split(r"(?<=\?=)\r?\n[ \t]+(?==\?)", raw)
    if len(parts) == 1:
        return
    defects = []
    subject = decode_header_part(raw, defects=defects)
    if defects or has_control_characters(subject) or "=?" in subject:
        return
    if subject == current or subject != msg.subject:
        return
    words = [decode_header_part(part) for part in parts]
    if "".join(words) == subject and " ".join(words) == current:
        eml.replace_header("Subject", subject)


def extract_msg_convert(fp):
    """
    Convert an Outlook ``.msg`` file to ``.eml`` using the pure-Python
    ``extract-msg`` library (no external Perl tool required).

    The ``extract_msg`` import is performed lazily inside this function so
    that the package keeps importing with zero runtime dependencies when
    the optional ``outlook`` extra is not installed.

    Args:
        fp (string): file path of the Outlook ``.msg`` mail

    Returns:
        tuple: ``(eml_path, info)`` where ``eml_path`` is the path of the
        converted ``.eml`` file and ``info`` is a short descriptive string

    Raises:
        ImportError: if the ``extract-msg`` library is not installed
        MailParserOSError: if the ``.msg`` is not a convertible email
            message (e.g. a contact or calendar item)
        MailParserOutlookError: if the ``.msg`` is malformed or the
            library fails on it; the library error is ``__cause__``
        MailParserRecursionError: if the ``.msg`` is nested too deeply
            to convert
        OSError: if ``fp`` cannot be opened; this is the caller's
            mistake
    """
    import extract_msg  # lazy: keep package import stdlib-only

    log.debug("Started converting Outlook email with extract-msg")
    # The path is the caller's: opened here, its errors stay what they
    # are, and every error below is about the content of the file.
    with open(fp, "rb"):
        pass
    try:
        msg = extract_msg.openMsg(fp)
        try:
            # openMsg() may return a non-email MSGFile (contact, calendar,
            # task...) which cannot be rendered as an email message.
            as_email_message = getattr(msg, "asEmailMessage", None)
            if as_email_message is None:
                raise MailParserOSError(
                    f"Outlook file {fp!r} is not a convertible email "
                    f"message (type {type(msg).__name__})"
                )
            eml = as_email_message()
            _restore_outlook_subject(msg, eml)
            info = f"{eml.get('From', '')} | {eml.get('Subject', '')}".strip()
            # Serialize before the temp file exists: a failure here must
            # not leave an empty ``.eml`` behind.
            data = eml.as_bytes()
        finally:
            msg.close()
    except (MailParserError, MemoryError):
        # Not a malformed file: our own errors, or the machine's.
        raise
    except RecursionError as e:
        raise MailParserRecursionError(
            "Outlook file nesting too deep to convert"
        ) from e
    except Exception as e:
        # The .msg is attacker-controlled and the libraries raise a wide,
        # unstable set (extract_msg, olefile.OleFileError which is an
        # OSError, ValueError, IndexError, ...), so no narrow tuple holds.
        # The message names the class only: the text of a decoding error
        # holds the whole stream it could not decode.
        raise MailParserOutlookError(
            f"Cannot convert Outlook file {fp!r}: {type(e).__name__}"
        ) from e

    temp = _new_outlook_tempfile()
    with open(temp, "wb") as f:
        f.write(data)
    return temp, info


def msgconvert(email):
    """
    Exec msgconvert tool, to convert msg Outlook
    mail in eml mail format

    Args:
        email (string): file path of Outlook msg mail

    Returns:
        tuple with file path of mail converted and
        standard output data (str)

    Raises:
        MailParserOSError: if msgconvert is missing, times out or fails.
    """
    log.debug("Started converting Outlook email")
    temp = _new_outlook_tempfile()
    command = ["msgconvert", "--outfile", temp, email]

    try:
        out = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )

    except OSError as e:
        _safe_remove(temp)
        message = (
            "Cannot convert Outlook .msg: no conversion backend "
            "available. Install pure-Python support with "
            "'pip install mail-parser[outlook]', or install the "
            "'msgconvert' Perl tool "
            f"(libemail-outlook-message-perl). {e!r}"
        )
        log.exception(message)
        raise MailParserOSError(message)

    else:
        try:
            stdoutdata, _ = out.communicate(timeout=_MSGCONVERT_TIMEOUT)
        except subprocess.TimeoutExpired:
            out.kill()
            out.communicate()
            _safe_remove(temp)
            message = (
                f"msgconvert did not finish within {_MSGCONVERT_TIMEOUT}s; "
                "aborting Outlook conversion"
            )
            log.error(message)
            raise MailParserOSError(message)
        if out.returncode != 0:
            _safe_remove(temp)
            raise MailParserOSError(f"msgconvert exited with {out.returncode}")
        return temp, stdoutdata.decode("utf-8", errors="replace").strip()


def get_from_clause(received):
    """
    Return the value of the ``from`` clause of a Received header.

    The sender address lives in the ``from`` clause; the ``by`` clause
    names the *receiving* server and must never be mistaken for it.
    Clause boundaries use the same context-aware scanner as parsing,
    ignoring comments and quoted strings. This also matters because a plain
    ``received.find("by")`` also matches inside a hostname — ``derby``,
    ``nearby`` — and the hostname comes from the sender's HELO. A false
    match truncates the clause, extraction fails on the genuine hop, and
    the caller falls through to older attacker-forged Received headers
    (CWE-345). A word-boundary ``\\bby\\b`` is not enough either: ``.``
    is a non-word character, so it still matches in ``host.by.example``.

    Args:
        received (string): raw Received header value

    Returns:
        string with the ``from`` clause value, or an empty string when the
        header has no ``from`` clause
    """
    return next((v for k, v in _trace_clauses(received) if k == "from"), "")


def _trace_clauses(received):
    """
    Return the clauses of a Received header, or none when it is ambiguous.

    Args:
        received (string): raw Received header value

    Returns:
        list of (keyword, value) tuples
    """
    try:
        return split_received(received)[0]
    except MailParserReceivedParsingError:
        # Ambiguous delimiters on the authoritative hop must stop the walk.
        return []


def group_spans(text):
    """
    Return the spans of ``text`` enclosed in a ``(`` or ``[`` group.

    A single left-to-right pass, so the caller can classify many positions
    without re-scanning the prefix for each one. Nesting is tracked with a
    depth counter and an unclosed group runs to the end of the string.

    Args:
        text (string): text to scan

    Returns:
        list of (start, end) tuples, in order, excluding the delimiters
    """
    spans = []
    try:
        split_received(text, groups=spans)
    except MailParserReceivedParsingError:
        # The helper also exposes incomplete groups for existing callers;
        # attribution only calls it after get_from_clause validated them.
        pass
    return spans


def in_spans(position, spans):
    """
    Return True when ``position`` falls inside one of ``spans``.

    Args:
        position (int): offset to test
        spans (list): (start, end) tuples

    Returns:
        bool
    """
    return any(start <= position < end for start, end in spans)


class SenderAddresses(NamedTuple):
    """
    What the ``from`` clause of one trace header says of the sender.

    Attributes:
        addresses (list): IP address strings the receiving server wrote,
            in the order they appear, all of them the same address;
            empty when ``ambiguous``
        ambiguous (bool): the clause does not say which address the
            server found: one stands where the server or the sender may
            have written it, or the clause names more than one
    """

    addresses: list
    ambiguous: bool


_NAME_CHARS = frozenset(NAME_CHARS)
_IPV6_NAME_CHARS = _NAME_CHARS | {":"}
_IPV6_TAG = "IPv6:"
# No space, so that the first token stays one token, and no name
# character, so that the address after the tag starts a match.
_IPV6_TAG_FILLER = "/" * len(_IPV6_TAG)
# What may follow the address of a literal that is a whole token.
_LITERAL_END_RE = re.compile(r"\](?::[0-9]{1,5})?")


def _is_address_token(text, match, tag_ends):
    """
    Tell an address written on its own from one inside a longer name.

    The patterns already refuse a name character before the match; what
    is left is the character after it and the one before its tag.

    Args:
        text (string): the ``from`` clause, its ``IPv6:`` tags blanked
        match (re.Match): a match of ``IPV4_TOKEN_RE`` or
            ``IPV6_TOKEN_RE`` in it
        tag_ends (set): the offsets that follow a blanked ``IPv6:`` tag

    Returns:
        bool: False when a name character touches the match, as in
        ``1.2.3.4.example``, ``1.2.3.4.5`` or ``rdnsIPv6:2001:db8::1``
    """
    start, end = match.span()
    glue = _IPV6_NAME_CHARS if ":" in match.group() else _NAME_CHARS
    if start in tag_ends:
        tag = start - len(_IPV6_TAG)
        if text[max(tag - 1, 0) : tag] in glue:
            return False
    return text[end : end + 1] not in glue


def _is_literal_token(token, match, tag_ends):
    """
    Tell whether a match is the address of a literal that is the token.

    Args:
        token (string): the first token of the ``from`` clause
        match (re.Match): an address match inside it
        tag_ends (set): the offsets that follow a blanked ``IPv6:`` tag

    Returns:
        bool: True for ``[ip]``, ``[IPv6:ip]`` and ``[ip]:port``
    """
    start = match.start()
    if start in tag_ends:
        start -= len(_IPV6_TAG)
    return (
        start == 1
        and token[0] == "["
        and _LITERAL_END_RE.fullmatch(token, match.end()) is not None
    )


def _is_token_and_comment(clause, first_token_end, groups):
    """
    Tell whether a clause is one literal token and one flat comment.

    Args:
        clause (string): the ``from`` clause
        first_token_end (int): the offset that follows its first token
        groups (list): the spans of its groups, in order

    Returns:
        bool: True for ``[ip] (text)``: the literal of the token, then
        a comment with no comment inside, and nothing else
    """
    if len(groups) != 2 or groups[0][1] >= first_token_end:
        return False
    start, end = groups[1]
    return (
        clause[start - 1] == "("
        and first_token_end < start - 1
        and end < len(clause)
        and not clause[first_token_end : start - 1].strip(_FWS)
        and not clause[end + 1 :].strip(_FWS)
        and "(" not in clause[start:end]
    )


def _address_key(text):
    """
    Return a value equal for two spellings of one IP address.

    Args:
        text (string): a candidate IP address or receiver name

    Returns:
        the parsed address, or the text when it is no valid address
    """
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return text


def from_clause_addresses(clause):
    """
    Return the IP addresses the receiving server wrote in a ``from`` clause.

    Within the clause two places hold the name the sender gave, and an
    address there is tolerated beside the one of the server:

    * **the first token** — the HELO name.  It may be an address
      literal (``EHLO [8.8.8.8]``, the form RFC 5321 section 4.1.4 asks
      of a client with no name), so it is never a candidate.
    * **the argument of a HELO marker** inside a comment — Exim's
      ``(helo=x)``, CommuniGate's ``(account a@b HELO x)``: the one
      token after the marker.

    Every other address of the clause is a candidate, wherever it
    stands: in a comment, in a quoted string or bare.  A server that
    records a HELO name of several words as it is lets the sender open
    a quoted string or a comment around the comment the server writes
    next; asking for an address "inside a group" then dropped the
    address of the server and kept the sender's.  An address inside a
    longer name (``static.4.3.2.1.example``) is a part of that name
    and no candidate.

    What is left is not all the server's: it writes text the sender
    chose next to its own finding, after it (Postfix ``(Authenticated
    sender: x)`` and ``(Client CN "x")``, Courier ``(AUTH: LOGIN x)``,
    Exim ``ident=x``) or before it (a HELO name with a comment in it
    that the server records as it is, a reverse name).  Position does
    not tell them apart, so the clause must name **one** address,
    however many times: with two different ones it is ambiguous and no
    address is returned.  Taking the last one returned the sender's.

    Inside a comment with a HELO marker only two things are read: the
    first token, where Exim writes the connection address
    (``([ip]:port helo=x)``), and the argument.  An address anywhere
    else in it makes the clause ambiguous: between the first token and
    the marker CommuniGate writes the account of the sender and a
    server that wrote ``(rdns [ip] helo=x)`` would put its finding;
    after the argument Exim writes the ident reply, and a marker the
    sender left open (``(helo=y`` at the end of a HELO name) is
    followed by the comment of the server itself.

    The one concession is the Exim/CommuniGate layout ``from [ip]
    (helo=x)``, where the MTA writes the address as the first token
    precisely because it recorded the HELO name separately.  It is
    accepted only when no other candidate exists, the HELO marker is
    itself inside a group and the token is a literal, ``[ip]`` or
    ``[ip]:port``, as both servers write it — the residual is a sender
    who writes comment syntax into their own HELO name *and* whose MTA
    records it verbatim, on a hop naming no other address.  A bare
    address there is a name: qmail writes the reverse name of the
    client first, and an ident reply ``helo=x`` turns its own
    ``(ident@ip)`` comment into a HELO argument, which left
    ``from 8.8.8.8 (HELO x) (helo=x@1.2.3.4)`` with ``8.8.8.8``.
    The clause must also be that layout and nothing more, the token
    and one comment with no comment inside: a HELO name ``[8.8.8.8]
    (helo=x) "`` whose quote a later field closes hides the comment of
    the server in a quoted string, and the literal was left alone.

    Args:
        clause (string): value of the ``from`` clause, without its keyword

    Returns:
        SenderAddresses: the addresses, and whether the clause is
        ambiguous
    """
    candidates, uncertain = _from_clause_tokens(clause)
    if uncertain or len({_address_key(a) for a in candidates}) > 1:
        return SenderAddresses([], True)
    return SenderAddresses(candidates, False)


def _from_clause_tokens(clause):
    """Return candidate spellings and any unresolved HELO context."""
    if not clause:
        return [], False
    # Blank the "IPv6:" tag with a non-space filler of the same width:
    # offsets stay aligned, and no new token boundary is created
    # inside the sender's own token.
    tag_ends = {match.end() for match in _IPV6_TAG_RE.finditer(clause)}
    from_part = _IPV6_TAG_RE.sub(_IPV6_TAG_FILLER, clause)

    groups = group_spans(from_part)
    # A multi-word HELO can contain clause words and fake IPs. Once
    # comments remain intact, excluding only its first token would
    # promote the trailing sender text. Exclude through the enclosing
    # group's end, while retaining the connection IP an MTA writes as
    # the first token of that comment.
    arguments = []
    helo_spans = helo_argument_spans(from_part, groups, arguments)
    first_token_end = len(from_part.split(" ", 1)[0])

    # Merge both families positionally.  Choosing IPv4 over IPv6 by
    # family let one private literal at EHLO suppress the IPv6 scan and
    # hide the real sender.
    matches = sorted(
        (
            match
            for regex in (IPV4_TOKEN_RE, IPV6_TOKEN_RE)
            for match in regex.finditer(from_part)
            # The text as written: the filler of a tag is no name
            # character, the tag after "8.8.8.8IPv6:" is.
            if _is_address_token(clause, match, tag_ends)
        ),
        key=lambda m: m.start(),
    )
    kept = []
    index = 0
    uncertain = False
    for match in matches:
        pos = match.start()
        while index < len(helo_spans) and helo_spans[index][1] <= pos:
            index += 1
        if index < len(helo_spans) and helo_spans[index][0] <= pos:
            start, end = arguments[index]
            if start <= pos < end:
                continue
            uncertain = True
        kept.append(match)

    candidates = [m.group() for m in kept if m.start() >= first_token_end]
    if (
        not candidates
        and helo_spans
        and _is_token_and_comment(from_part, first_token_end, groups)
    ):
        # Exim/CommuniGate: the address is the first token because the
        # HELO name was recorded in the comment instead.
        first_token = from_part[:first_token_end]
        candidates = [
            m.group()
            for m in kept
            if m.start() < first_token_end
            and _is_literal_token(first_token, m, tag_ends)
        ]
    return candidates, uncertain


# The word "by" where the scanner would read a keyword if nothing
# enclosed it: after white space or a delimiter, before white space.
_BY_WORD_RE = re.compile(
    r"(?:^|(?<=[ \t\r\n()\[\]\"<]))by(?=[ \t\r\n]|$)", re.I | re.A
)


def clause_sender_addresses(clauses):
    """
    Return the addresses of the ``from`` clause of split trace clauses.

    The clause is read only when ``by`` follows it and comes once, the
    order of RFC 5321 section 4.4. A server that records a HELO name
    of several words as it is lets the sender write a keyword: in
    ``from x ([8.8.8.8]) by z (rdns [1.2.3.4]) by mx`` the first
    ``by`` ends the clause inside the name, before the comment of the
    server, and what the clause then holds is the sender's alone. Such
    a clause names no address, and it is ambiguous when it holds one.

    The ``by`` clause must not hold the word again, inside a comment
    or a quoted string: one opened after the keyword in the name and
    closed by a later field of the sender (the recipient, the
    authenticated user) hides the ``by`` of the server from the
    scanner, and the sender's is then the only one. The word is not
    looked for in the clauses after it: Exim writes the envelope
    sender there, and ``<"x by q"@evil.example>`` would let every
    sender take the address away from a hop that is in order.

    Args:
        clauses (list): (keyword, value) tuples of ``split_received()``

    Returns:
        SenderAddresses: the addresses, and whether the clause is
        ambiguous
    """
    clause, uncertain = _sender_clause(clauses)
    found = from_clause_addresses(clause)
    if uncertain:
        return SenderAddresses([], bool(found.addresses) or found.ambiguous)
    return found


def _sender_clause(clauses):
    """Return the first from value and whether its end is uncertain."""
    keywords = [keyword for keyword, _ in clauses]
    if "from" not in keywords:
        return None, False
    index = keywords.index("from")
    uncertain = (
        keywords[index + 1 : index + 2] != ["by"]
        or keywords.count("by") != 1
        or _BY_WORD_RE.search(clauses[index + 1][1]) is not None
    )
    return clauses[index][1], uncertain


_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def receiver_hostname(name: str) -> str | None:
    """Return the canonical ASCII DNS name of a receiver or None.

    Args:
        name: complete hostname without surrounding whitespace.

    Returns:
        Lowercase hostname without a final root dot, or None for
        malformed labels, address literals and non-ASCII input.
    """
    if len(name) > 254 or not name.isascii():
        return None
    host = name.removesuffix(".").lower()
    if len(host) > 253 or not all(
        _DNS_LABEL.fullmatch(label) for label in host.split(".")
    ):
        return None
    return host if isinstance(_address_key(host), str) else None


def sender_hop_evidence(value: str):
    """Read the receiver and peer candidates of one stored trace field.

    Args:
        value: original Received field body, in wire order.

    Returns:
        Tuple of normalized receiver, distinct canonical IPs in order,
        selection problem or None, and clause name or None. Invalid
        spellings remain available in the original field.
    """
    clauses = _trace_clauses(value)
    receivers = [v for k, v in clauses if k == "by"]
    receiver = None
    if len(receivers) == 1:
        host = receivers[0].partition(" ")[0].partition("(")[0]
        receiver = receiver_hostname(host)

    clause, uncertain = _sender_clause(clauses)
    if clause is None:
        return receiver, [], "no-peer", None
    tokens, helo_uncertain = _from_clause_tokens(clause)
    peers = {}
    invalid = False
    for token in tokens:
        address = _address_key(token)
        if isinstance(address, str):
            invalid = True
        else:
            peers[str(address)] = None
    reason = None
    if uncertain or helo_uncertain or len(peers) > 1:
        reason = "ambiguous-peer"
    elif invalid:
        reason = "invalid-peer"
    elif not peers:
        reason = "no-peer"
    return receiver, list(peers), reason, "from"


def sender_ip_candidates(received_header):
    """
    Return the IP addresses named in the ``from`` clause of a header.

    Only the ``from`` clause is searched: the ``by`` clause holds the
    receiving server, whose IP must never be reported as the sender's.
    The clauses are split by the scanner that anchors on the RFC 5321
    keywords — see ``get_from_clause()`` for why a substring search
    for ``"by"`` is spoofable (CWE-345). Which clause is read is the
    matter of ``clause_sender_addresses()``, what is read inside it of
    ``from_clause_addresses()``.

    Args:
        received_header (string): The received header string

    Returns:
        SenderAddresses: the addresses, and whether the clause is
        ambiguous
    """
    return clause_sender_addresses(_trace_clauses(received_header))


def parse_received(received, *, defects=None):
    """
    Parse a single received header by tokenizing on RFC 5321 §4.4 keywords.

    Uses a keyword-based splitter to divide the header into clauses
    (from, by, via, with, id, for, envelope-from, envelope-sender),
    then extracts the date from after the semicolon.

    Arguments:
        received {str} -- single received header
        defects {list} -- optional destination for recovery diagnostics

    Raises:
        MailParserReceivedParsingError -- Raised when a
            received header cannot be parsed

    Returns:
        dict -- values by clause
    """

    values_by_clause = {}
    envelope_defects = []

    clauses, date = split_received(received, defects=defects)
    if date is not None:
        values_by_clause["date"] = date

    for keyword, value in clauses:
        if keyword in ("envelope-from", "envelope-sender"):
            address = extract_envelope_address(value, defects=envelope_defects)
            if address is not None:
                values_by_clause[keyword.replace("-", "_")] = address
        elif keyword == "for":
            values_by_clause[keyword] = value
        elif keyword == "from":
            # RFC 5321: only one 'from' clause per received header.
            # Only accept the first occurrence; subsequent ones come from
            # IBM-style "for <addr> from <sender>" constructs.
            if "from" not in values_by_clause:
                values_by_clause[keyword] = value
        else:
            values_by_clause[keyword] = value

    # --- Step 3: Extract envelope-from/sender from within clause values ---
    # Some MTAs embed envelope-from inside parenthesized comments in the
    # 'by' clause, e.g.: "by host.com (envelope-from <addr>)"
    for clause_key in ("by", "from", "with"):
        clause_val = values_by_clause.get(clause_key, "")
        for env_key, env_name in (
            ("envelope_from", "envelope-from"),
            ("envelope_sender", "envelope-sender"),
        ):
            if env_key not in values_by_clause:
                address = extract_envelope_address(
                    clause_val, marker=env_name, defects=envelope_defects
                )
                if address is not None:
                    values_by_clause[env_key] = address

    if defects is not None:
        # Each diagnostic will carry the complete raw field. Aggregate
        # repeated reasons before that evidence is attached/serialized.
        reasons = {}
        for diagnostic in envelope_defects:
            reason = diagnostic["reason"]
            recovered = diagnostic["recovered"]
            reasons[reason] = reasons.get(reason, False) or recovered
        defects.extend(
            {"reason": reason, "recovered": recovered}
            for reason, recovered in reasons.items()
        )

        # The clauses as split above: no second scan of the header.
        if clause_sender_addresses(clauses).ambiguous:
            defects.append(
                {"reason": "ambiguous-sender-address", "recovered": False}
            )

    if not values_by_clause:
        msg = "Unable to match any clauses in %s" % (received)
        raise MailParserReceivedParsingError(msg)

    log.debug("Parsed clauses: %s", list(values_by_clause.keys()))
    return values_by_clause


def receiveds_parsing(
    receiveds, *, defects=None, date_defects=None, on_error=None
):
    """
    This function parses the receiveds headers.

    Args:
        receiveds (list): list of raw receiveds headers
        defects (list): optional destination for occurrence diagnostics.
        date_defects (list): optional destination for timestamp diagnostics.
        on_error (callable): receives the defect dict of a header that
            failed unexpectedly; that hop is kept as its raw text and the
            others are parsed as usual. Without it the failure propagates.

    Returns:
        a list of parsed receiveds headers with first hop in first position
    """

    parsed = []
    n = len(receiveds)
    log.debug(f"Nr. of receiveds. {n}")

    for idx, received in enumerate(receiveds):
        log.debug(f"Parsing received {idx + 1}/{n}")
        log.debug(f"Try to parse {received!r}")
        diagnostics = []
        raw_evidence = received.encode("utf-8", "backslashreplace").decode(
            "utf-8"
        )
        value = received
        hop = {"raw": raw_evidence}
        with UnitGuard(
            "received-header",
            on_error,
            header="received",
            occurrence=idx,
            raw=received,
        ) as unit:
            try:
                # BytesParser stores raw octets using surrogateescape.
                # Decode valid UTF-8 for display, retaining malformed
                # octets losslessly.
                value = received.encode("utf-8", "surrogateescape").decode(
                    "utf-8", "surrogateescape"
                )
            except UnicodeEncodeError:
                pass
            try:
                values_by_clause = parse_received(value, defects=diagnostics)
            except MailParserReceivedParsingError as error:
                # Preserve original folding and delimiters, not
                # normalized text.
                reason = str(error)
                # Unrecognized but balanced obsolete trace tokens are not
                # necessarily invalid (RFC 5322 section 4.5.7).
                if not reason.startswith("Unable to match any clauses"):
                    diagnostics.append({"reason": reason, "recovered": False})
            else:
                hop = {
                    key: item.encode("utf-8", "backslashreplace").decode(
                        "utf-8"
                    )
                    for key, item in values_by_clause.items()
                }
        if unit.failed:
            # Only the unit's own evidence survives: the raw hop.
            hop = {"raw": raw_evidence}
            diagnostics.clear()
        parsed.append(hop)
        if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            diagnostics.append(
                {
                    "reason": "invalid-utf8",
                    "recovered": "raw" not in parsed[-1],
                }
            )
        if defects is not None:
            for defect in diagnostics:
                defect.update(
                    raw=raw_evidence, header="received", occurrence=idx
                )
                defects.append(defect)

    log.debug(
        "len(receiveds) %s, len(parsed) %s" % (len(receiveds), len(parsed))
    )

    if len(receiveds) != len(parsed):  # pragma: no cover
        # something really bad happened,
        # so just return raw receiveds with hop indices
        log.error(
            "len(receiveds): %s, len(parsed): %s, receiveds: %s, \
            parsed: %s"
            % (len(receiveds), len(parsed), receiveds, parsed)
        )
        return receiveds_not_parsed(receiveds)

    else:
        # all's good! we have parsed or raw receiveds for each received header
        return receiveds_format(
            parsed,
            raw_headers=receiveds,
            date_defects=date_defects,
            on_error=on_error,
        )


def convert_mail_date(date):
    """Convert a recoverable mail date to a UTC datetime and offset.

    Args:
        date (str): modern or obsolete RFC 5322 date-time value.

    Returns:
        tuple: UTC datetime and the legacy signed decimal-hour offset.
        An inconsistent weekday retains the numerical date; MailParser
        additionally exposes its occurrence-aware diagnostic.

    Raises:
        ValueError: syntax or components prevent a safe selected datetime.
    """
    result = parse_mail_date(date)
    if result.value is None:
        raise ValueError(f"Cannot parse date: {date!r}")
    return result.value, result.timezone


def receiveds_not_parsed(receiveds):
    """
    If receiveds are not parsed, makes a new structure with raw
    field. It's useful to have the same structure of receiveds
    parsed.

    Args:
        receiveds (list): list of raw receiveds headers

    Returns:
        a list of not parsed receiveds headers with first hop in first position
    """
    log.debug("Receiveds for this email are not parsed")

    output = []
    counter = Counter()

    for i in receiveds[::-1]:
        j = {"raw": i.strip()}
        j["hop"] = counter["hop"] + 1
        counter["hop"] += 1
        output.append(j)

    return output


def receiveds_format(
    receiveds, *, raw_headers=None, date_defects=None, on_error=None
):
    """
    Given a list of receiveds hop, adds metadata and reformat
    field values

    Args:
        receiveds (list): list of receiveds hops already formatted
        raw_headers (list): optional original fields in wire order.
        date_defects (list): optional destination for timestamp diagnostics.
        on_error (callable): receives the defect dict of a hop whose date
            failed unexpectedly; that hop is kept as its raw text with no
            parsed date and the others are formatted as usual. Without it
            the failure propagates.

    Returns:
        list of receiveds reformated and with new fields
    """
    log.debug("Receiveds for this email are parsed")

    output = []
    counter = Counter()

    for occurrence in range(len(receiveds) - 1, -1, -1):
        i = receiveds[occurrence]
        # Clean strings
        j = {k: (v if k == "raw" else v.strip()) for k, v in i.items() if v}

        # Add hop
        j["hop"] = counter["hop"] + 1

        # Add UTC date
        if "date" in i:
            raw = raw_headers[occurrence] if raw_headers else i["date"]
            with UnitGuard(
                "received-header",
                on_error,
                header="received",
                occurrence=occurrence,
                raw=raw,
            ) as unit:
                result = parse_mail_date(i["date"])
                diagnostics = (
                    date_diagnostics(result, raw, "received", occurrence)
                    if date_defects is not None
                    else ()
                )
            if unit.failed:
                # Only the unit's own evidence survives: the raw hop.
                j = {
                    "raw": raw.encode("utf-8", "backslashreplace").decode(
                        "utf-8"
                    ),
                    "hop": j["hop"],
                }
            else:
                j["date_utc"] = result.value
                if date_defects is not None:
                    date_defects.extend(diagnostics)

        # Add delay
        size = len(output)
        now = j.get("date_utc")

        if size and now:
            before = output[counter["hop"] - 1].get("date_utc")
            if before:
                j["delay"] = (now - before).total_seconds()
            else:
                j["delay"] = 0
        else:
            j["delay"] = 0

        # append result
        output.append(j)

        # new hop
        counter["hop"] += 1

    for i in output:
        if i.get("date_utc"):
            i["date_utc"] = i["date_utc"].isoformat()
    return output


def get_to_domains(to=[], reply_to=[]):
    domains = set()
    for i in to + reply_to:
        try:
            domains.add(i[1].split("@")[-1].lower().strip())
        except (KeyError, IndexError):
            pass

    return list(domains)


def decode_headers(headers):
    """
    Decode the raw values of a single header name with the correct charset.

    Args:
        headers (list): raw values of one header name, or None if absent

    Returns:
        str if there is one value
        list if there are more than one
        empty str if the header is absent
    """

    if not headers:
        return str()

    decoded = [decode_header_part(i) for i in headers]
    if len(decoded) == 1:
        # in this case return a string
        return decoded[0].strip()
    # in this case return a list
    return decoded


_STANDARD_HEADERS = HeaderRegistry()


def _standard_header_fetch(policy, name, value):
    """Recognize inherited stdlib fetching without overriding custom code."""
    fetch = getattr(type(policy), "header_fetch_parse", None)
    if fetch is EmailPolicy.header_fetch_parse:
        # A stock registry can map an individual field to a custom
        # class. Compare its two bases, since each lookup creates a
        # fresh class even when both mappings are identical.
        return (
            type(policy.header_factory) is HeaderRegistry
            and type(value).__bases__ == _STANDARD_HEADERS[name].__bases__
        )
    return fetch in (
        Compat32.header_fetch_parse,
        RecoveringPolicy.header_fetch_parse,
    )


def get_header(message, name):
    """
    Gets an email.message.Message and a header name and returns
    the mail header decoded with the correct charset.

    Args:
        message (email.message.Message): email message object
        name (string): header to get

    Returns:
        str if there is an header
        list if there are more than one
    """

    name = name.lower()
    headers = []
    policy = message.policy
    for key, raw in message.raw_items():
        if key.lower() != name:
            continue
        value = fetch_header(policy, key, raw)
        # Standard policies can replace escaped octets with U+FFFD.
        # Give the decoder the original octets in that case, without
        # changing custom policy results or the Received trust index.
        if (
            isinstance(raw, str)
            and isinstance(value, str)
            and _REPLACEMENT in value
            and _ESCAPES_RE.search(raw)
            and _standard_header_fetch(policy, name, value)
        ):
            value = raw
        headers.append(value)
    log.debug(f"Getting header {name!r}: {headers!r}")
    return decode_headers(headers)


def get_mail_keys(message, complete=True):
    """
    Given an email.message.Message, return a set with all email parts to get

    Args:
        message (email.message.Message): email message object
        complete (bool): if True returns all email headers

    Returns:
        set with all email parts
    """

    if complete:
        log.debug("Get all headers")
        all_headers_keys = {i.lower() for i in message.keys()}
        all_parts = ADDRESSES_HEADERS | OTHERS_PARTS | all_headers_keys
    else:
        log.debug("Get only mains headers")
        all_parts = ADDRESSES_HEADERS | OTHERS_PARTS

    log.debug("All parts to get: {}".format(", ".join(all_parts)))
    return all_parts


def safe_print(data):  # pragma: no cover
    try:
        print(data)
    except UnicodeEncodeError:
        print(data.encode("utf-8"))


def print_mail_fingerprints(data):  # pragma: no cover
    md5, sha1, sha256, sha512 = fingerprints(data)
    print(f"md5:\t{md5}")
    print(f"sha1:\t{sha1}")
    print(f"sha256:\t{sha256}")
    print(f"sha512:\t{sha512}")


def raw_payload(part):
    """
    Return a part's payload without decoding its transfer encoding.

    ``Message.get_payload(decode=False)`` applies the charset the sender
    declared. The email package guards that decode against an unknown
    charset name, but not against a codec that refuses the operation
    outright: ``charset="undefined"`` raises a bare ``UnicodeError``, which
    would abort the parse of the whole message.

    A part of the caller is read through ``RecoveringMessage.reading()``:
    its own accessors raise ``TypeError`` for an RFC 2231 charset (up to
    Python 3.11) or for parameter sections with and without a number
    (before 3.13.18, 3.14.10 and 3.15.2), and ``UnicodeEncodeError`` when
    its policy fetches a transfer encoding holding a lone surrogate.

    Args:
        part (email.message.Message): part to read

    Returns:
        the payload as the email package returns it, or the undecoded bytes
        when the declared charset cannot be applied
    """
    part = RecoveringMessage.reading(part)
    try:
        return part.get_payload(decode=False)
    except _CHARSET_ERRORS:
        log.warning("Cannot apply the declared charset, reading raw bytes")
        return part.get_payload(decode=True)


def _refusing_parts(error, root):
    """
    Name the parts whose flattening a charset error ended.

    The generator flattens every sub-part with a nested ``flatten()``
    call, so the error leaves one frame for each part it passed
    through: the part that refused its charset and every container
    around it.  Flattening one of them alone ends in the same error
    only if it repeats the same steps, so a part is named when it has
    the class and the policy of ``root`` and was written with the line
    length ``root`` was.  Below ``multipart/signed`` the generator
    writes headers without a length limit, and a policy may refuse a
    header there that it folds when the part is flattened alone;
    ``compat32`` writes or refuses a header whatever the limit is.

    A frame without the expected locals names no part, and that part
    is flattened again: the cost of a pass, never another output.

    Args:
        error (Exception): charset error raised while flattening root
        root (email.message.Message): part the flattening started from

    Returns:
        set of the parts that raise the same error when flattened alone
    """
    passes = [
        (
            frame.f_locals.get("msg"),
            getattr(frame.f_locals.get("policy"), "max_line_length", None),
        )
        for frame, _ in traceback.walk_tb(error.__traceback__)
        if frame.f_code is _FLATTEN_CODE
    ]
    if not passes:
        return set()
    any_length = isinstance(root.policy, Compat32)
    root_length = passes[0][1]
    return {
        part
        for part, length in passes
        if type(part) is type(root)
        and getattr(part, "policy", None) is root.policy
        and (any_length or (length is not None and length == root_length))
    }


def _folded_header(policy, name, value):
    """Write one header of the hand-written flattening.

    Through ``policy.fold()``, as the generator writes it, and checked as
    the generator checks it: the text must end with a line break and
    every further line must be a continuation, or the value would hold a
    header of its own, a blank line or a delimiter.  A policy that
    raises or fails the check (``Compat32`` breaks a line at a form feed,
    which the feed parser does not) gives way to ``RECOVERING_POLICY``,
    which writes the value as stored and turns every break that is no
    continuation into one.  A value that is not a str (an
    ``email.header.Header`` of the caller) is read through
    ``stored_text()`` first, so a break inside it is turned into a
    continuation the same way.

    Args:
        policy (email.policy.Policy): policy of the part
        name (str): header name
        value: stored header value

    Returns:
        str: the header with its line separator
    """
    try:
        folded = policy.fold(name, value)
        lines = _LINE_BREAK_RE.split(folded)
        if (
            len(lines) > 1
            and all(line[:1] in (" ", "\t") for line in lines[1:-1])
            and not lines[-1]
        ):
            return folded
    except _FLATTEN_ERRORS:
        pass
    if not isinstance(value, str):
        value = stored_text(value)
    return RECOVERING_POLICY.fold(name, value)


def _delimited(part, texts):
    """Join the flattened sub-parts of a multipart as the generator does.

    The preamble, ``--boundary`` before each sub-part, ``--boundary--``
    and the epilogue (RFC 2046 section 5.1.1): without them a reader of
    the text sees no sub-part at all.  An empty boundary is written as
    it is (``--`` and ``----``), as the generator does in
    ``_keeping_empty_boundaries()``, and so is the missing boundary of
    a multipart of the caller (``RecoveringMessage.get_boundary()``),
    so that every pass writes the same delimiters and nothing is
    stored.  A part that is no multipart has none to write: the
    sub-parts follow one another.

    Args:
        part (email.message.Message): the multipart
        texts (list of str): the flattened sub-parts

    Returns:
        str: the body of the multipart
    """
    with _keeping_empty_boundaries():
        boundary = part.get_boundary()
    if boundary is None:
        return "".join(texts)
    preamble = part.preamble
    epilogue = part.epilogue
    return (
        (f"{preamble}\n" if isinstance(preamble, str) else "")
        + f"--{boundary}\n"
        + f"\n--{boundary}\n".join(texts)
        + f"\n--{boundary}--\n"
        + (epilogue if isinstance(epilogue, str) else "")
    )


def as_string_safe(part, *, budget=None, _known=None):
    """
    Flatten a part back to its textual form.

    ``Message.as_string()`` re-encodes an 8-bit body with the charset the
    sender declared, so a charset that cannot represent those bytes —
    ``utf-16``, ``idna``, or a non-text codec such as ``base64`` — raises
    out of the parse. Fall back to the raw bytes, which every codec
    survives, rather than losing the whole message.

    Args:
        part (email.message.Message): part to flatten; a plain message
            of the caller is flattened through a converted copy, and
            never changed
        budget: optional per-parse budget for container representations
        _known: private, for the calls this function makes to itself
            on the sub-parts: the parts already known to refuse
            ``as_string()`` and the ones known to refuse
            ``as_bytes()``, as a pair of sets

    Returns:
        the flattened part as a string
    """
    part = RecoveringMessage.flattening_copy(part)
    if _known is None:
        _known = (set(), set())
    text_refusing, bytes_refusing = _known

    # The part that refuses its charset fails every container around
    # it.  Flattened alone, each of them would flatten all that comes
    # before that part only to fail again: size times depth.  The first
    # failure names them, and none is flattened a second time.  With a
    # budget every pass is debited, also one that fails, so none is
    # skipped there: that would move the resource limit.
    header_refused = False
    if part not in text_refusing:
        try:
            with _keeping_empty_boundaries():
                if budget is None:
                    return part.as_string()
                return bounded_flatten(part, budget)
        except _FLATTEN_ERRORS as error:
            log.warning("Cannot flatten part with the declared charset")
            # The bytes generator of some releases writes a header the
            # text generator refuses, line break included: a part
            # refused for a header is not given to it.
            header_refused = isinstance(error, _HEADER_ERRORS)
            if budget is None:
                refusing = _refusing_parts(error, part)
                text_refusing.update(refusing)
                if header_refused:
                    bytes_refusing.update(refusing)

    if not header_refused and part not in bytes_refusing:
        try:
            with _keeping_empty_boundaries():
                data = (
                    part.as_bytes()
                    if budget is None
                    else bounded_flatten(part, budget, binary=True)
                )
            return data.decode("utf-8", "surrogateescape")
        except _FLATTEN_ERRORS as error:
            # BytesGenerator bypasses the charset only for text parts. A
            # part whose type is multipart but which carries no boundary
            # is routed to the generic multipart handler, which decodes
            # with the declared charset just like as_string() did.
            if budget is None:
                bytes_refusing.update(_refusing_parts(error, part))

    log.warning("Cannot flatten part, using its raw headers and body")
    header_chunks = []
    for k, v in part.raw_items():
        chunk = _folded_header(part.policy, k, v)
        if budget is not None:
            budget.spend(characters=len(chunk))
        header_chunks.append(chunk)
    headers = "".join(header_chunks)
    body = raw_payload(part)
    if isinstance(body, list):
        # A conforming multipart: flatten each sub-part the same way, since
        # the one that refused its charset may be nested any depth down.
        body = _delimited(
            part,
            [
                as_string_safe(sub, budget=budget, _known=_known)
                for sub in body
            ],
        )
    elif isinstance(body, bytes):
        # The charset was refused above, so raw_payload() fell back to the
        # undecoded bytes.  A part refused for a header keeps its text.
        body = body.decode("utf-8", "surrogateescape")
    if budget is not None:
        budget.spend(characters=len(headers) + len(body) + 1, nodes=1)
    return f"{headers}\n{body}"


def decode_base64_payload(payload):
    """
    Decode a base64 attachment payload the way a mail client would.

    ``base64.b64decode()`` rejects padding and alphabet errors that every
    MUA silently repairs, so a sender can strip one padding character to
    make an attachment undecodable here while it still reaches the
    recipient intact.

    Args:
        payload (string): base64 payload of an attachment

    Returns:
        the decoded bytes
    """
    data = re.sub(rb"[^A-Za-z0-9+/=]", b"", payload.encode("ascii", "ignore"))
    # Padding ends the stream, as RFC 2045 requires and every client does.
    # Splicing what follows onto the payload let a sender append bytes that
    # only this tool sees, changing the hash it reports for the attachment.
    data = data.split(b"=", 1)[0]
    if len(data) % 4 == 1:
        # A lone trailing character carries no complete byte. Padding it is
        # impossible, so drop it as every lenient decoder does: otherwise
        # adding one character is enough to make an attachment vanish from
        # the extraction directory while it still reaches the recipient.
        data = data[:-1]
    return base64.b64decode(data + b"=" * (-len(data) % 4))


def _attachment_bytes(binary, payload):
    """Return exactly the bytes to hash and write to disk."""
    if binary:
        return decode_base64_payload(payload)
    return payload.encode("utf-8", "surrogateescape")


def print_attachments(
    attachments, flag_hash, emit=safe_print
):  # pragma: no cover
    """Print each attachment as JSON, with its hashes when asked.

    Args:
        attachments (list): attachments as returned by MailParser
        flag_hash (bool): add the fingerprints of each payload
        emit: function that prints one JSON document
    """
    if flag_hash:
        for i in attachments:
            payload = _attachment_bytes(i["binary"], i["payload"])
            i["md5"], i["sha1"], i["sha256"], i["sha512"] = fingerprints(
                payload
            )

    for i in attachments:
        emit(json.dumps(i, ensure_ascii=False, indent=4))


def write_attachments(attachments, base_path):  # pragma: no cover
    """
    Write attachments with unique filenames for this attachment batch.

    A single hostile attachment must not cost the rest of the batch, so an
    unusable filename, an undecodable payload and a failing write are all
    logged and skipped. ``MailParserPathError`` is deliberately not caught:
    a containment failure is not a per-attachment problem.

    No attachment replaces another of the batch. Names are compared
    first (``_deduplicate_filename()``), then the filesystem is asked
    (``_BatchNames``): it alone knows every name it stores as one file.
    A file left by an earlier batch is still replaced.

    Args:
        attachments (list): attachments as returned by MailParser
        base_path (string): directory the attachments are written to

    Raises:
        MailParserPathError: if an attachment escapes ``base_path``
    """
    attachments = list(attachments)
    names = _BatchNames(base_path, len(attachments))

    for a in attachments:
        try:
            filename = _disk_filename(a["filename"])
        except ValueError:
            log.warning(
                f"Skipped attachment with invalid filename: {a['filename']!r}"
            )
            continue

        try:
            filename = names.free(filename)
            write_sample(
                binary=a["binary"],
                payload=a["payload"],
                path=base_path,
                filename=filename,
            )
            names.wrote(filename)
        except (OSError, ValueError):
            log.warning(f"Skipped attachment {filename!r}", exc_info=True)


# Lookups of one batch that may find a name taken, beyond two for each
# attachment. See _BatchNames.
_SPARE_LOOKUPS = 1000


class _BatchNames:
    """
    The names handed out and the files written in one batch.

    The comparison of names cannot know every rule of every filesystem:
    NTFS keeps a short alias of a long name (``EVIDEN~1.PDF``), and
    ``NUL`` is a device on Windows, where a write is lost. So each
    candidate is looked up, and one that is a file written in this
    batch, or no regular file, gives way to the next. A regular file
    the batch did not write is the output of an earlier run and is
    replaced, as before.

    The lookups that find a name taken are counted for the whole batch.
    A name is taken by a file of the batch behind an alias, or by an
    entry that was in the directory; when a filesystem has a rule the
    key does not hold, every spelling of one name starts its own row
    of candidates and walks the names the others took, a quadratic
    number of lookups for a sender who sends the spellings. Past the
    allowance an attachment whose name is taken is skipped.

    Args:
        base_path (str): directory the attachments are written to
        count (int): number of attachments in the batch
    """

    def __init__(self, base_path, count):
        self._base_path = base_path
        self._used = {}
        self._written = set()
        self._spare = 2 * count + _SPARE_LOOKUPS

    def free(self, filename):
        """
        Return a name that no file of this batch is stored under.

        Args:
            filename (str): basename an attachment is to be written under

        Returns:
            a basename not yet used in this batch, by name or on disk

        Raises:
            OSError: the name is taken and the allowance of the batch
                is spent
            ValueError: the candidate is not the name it would be
                written under
        """
        while True:
            candidate = _deduplicate_filename(filename, self._used)
            if _disk_filename(candidate) != candidate:
                # write_sample() would write another file than the one
                # looked up here and recorded by wrote().
                raise ValueError(f"No name on disk is {candidate!r}")
            if not self._taken(candidate):
                return candidate
            if not self._spare:
                raise OSError(
                    f"No free name on disk for attachment {filename!r}"
                )
            self._spare -= 1

    def wrote(self, filename):
        """
        Record the file an attachment was written to.

        Args:
            filename (str): basename returned by ``free()``

        Raises:
            OSError: the file cannot be looked up
        """
        self._written.add(self._identity(self._status(filename)))

    def _status(self, filename):
        return os.stat(os.path.join(self._base_path, filename))

    @staticmethod
    def _identity(status):
        return status.st_dev, status.st_ino

    def _taken(self, candidate):
        try:
            status = self._status(candidate)
        except (OSError, ValueError):
            # Nothing is stored under the name, or the system refuses
            # it: the write says which.
            return False
        return (
            not stat.S_ISREG(status.st_mode)
            or self._identity(status) in self._written
        )


# Win32 reads the text after a colon as the name of a stream of the file
# before it: "a.txt:s" is hidden inside "a.txt", "Re: invoice.pdf" inside
# an empty file "Re", and "a.txt::$DATA" is "a.txt" itself. It refuses
# the other characters. Only the Win32 path parser does this, whatever
# the filesystem, so the rule depends on the system the parser runs on.
_WIN32 = os.name == "nt"
_WIN32_UNUSABLE = dict.fromkeys(map(ord, '<>:"|?*'), "_")
_WIN32_UNUSABLE.update(dict.fromkeys(range(1, 32), "_"))


def _disk_filename(filename):
    """
    Return the basename an attachment is written under.

    ``_safe_attachment_filename()`` is also the ``safe_filename`` of
    the parsed mail, which must not depend on the system: the rules of
    the system that writes are applied here, at write time.

    On a volume without extended attributes (FAT, exFAT, some shares)
    macOS keeps those of ``a.txt`` in a file ``._a.txt``, and writes
    it when ``a.txt`` is written: an attachment of that name was
    replaced, or set the attributes of the other. No name starts with
    ``._``, on any system: the directory can be such a share.

    Args:
        filename (str): declared filename

    Returns:
        the basename, at most _MAX_FILENAME_BYTES bytes long

    Raises:
        ValueError: no usable basename
    """
    filename = _safe_attachment_filename(filename)
    if _WIN32:
        filename = filename.translate(_WIN32_UNUSABLE)
    if filename.startswith("._"):
        filename = _truncate_filename("_" + filename)
    return filename


def _safe_attachment_filename(filename):
    """Return an attachment filename without any directory components."""
    if not isinstance(filename, str) or "\x00" in filename:
        raise ValueError("Invalid attachment filename")

    # Treat both POSIX and Windows separators as directory separators on every
    # OS.
    filename = os.path.basename(filename.replace("\\", "/"))
    if filename in ("", ".", ".."):
        raise ValueError("Invalid attachment filename")

    return _truncate_filename(filename)


_COMPOUND_ATTACHMENT_EXTENSIONS = (
    ".tar.bz2",
    ".tar.gz",
    ".tar.lz",
    ".tar.lzma",
    ".tar.xz",
    ".tar.z",
    ".tar.zst",
)


def _split_attachment_extension(filename):
    """Split a filename while preserving common compressed-tar extensions."""
    lower_filename = filename.lower()
    for extension in _COMPOUND_ATTACHMENT_EXTENSIONS:
        root = filename[: -len(extension)]
        # A root of dots is no name: "..tar.gz" would get the candidates
        # "._1.tar.gz", which no attachment is written under.
        if lower_filename.endswith(extension) and root.strip("."):
            return root, filename[-len(extension) :]
    return os.path.splitext(filename)


# NAME_MAX is 255 bytes on Linux and macOS. Leave room for the "_1", "_2"
# suffixes _deduplicate_filename() appends after this truncation.
_MAX_FILENAME_BYTES = 240

# Room reserved inside the budget for the "_1", "_2" deduplication marker.
# Eight bytes would under-reserve from suffix 10**7 on, letting the marker
# push the name past the limit again.
_MAX_MARKER_BYTES = 11


def _split_within_budget(filename):
    """
    Split a basename into root and extension, both short enough to keep.

    An extension long enough to eat the whole budget is not an extension:
    keeping it would leave no room for the root, and a negative budget
    would slice the root from the wrong end.

    Args:
        filename (str): sanitized basename

    Returns:
        a (root, extension) tuple whose extension is at most half the budget
    """
    root, extension = _split_attachment_extension(filename)
    if len(extension.encode("utf-8")) > _MAX_FILENAME_BYTES // 2:
        return filename, ""
    return root, extension


def _clamp_to_budget(text, budget):
    """
    Cut a string to at most ``budget`` UTF-8 bytes.

    A partial multi-byte character left by the cut is dropped.

    Args:
        text (str): string to shorten
        budget (int): maximum length in UTF-8 bytes

    Returns:
        the string, at most ``budget`` bytes long
    """
    return text.encode("utf-8")[: max(0, budget)].decode("utf-8", "ignore")


def _truncate_filename(filename):
    """
    Shorten a basename so it fits NAME_MAX, keeping its extension.

    The limit is measured in UTF-8 bytes, not characters, because that is
    what the filesystem enforces.

    Args:
        filename (str): sanitized basename

    Returns:
        the basename, at most _MAX_FILENAME_BYTES bytes long
    """
    if len(filename.encode("utf-8")) <= _MAX_FILENAME_BYTES:
        return filename

    root, extension = _split_within_budget(filename)
    budget = _MAX_FILENAME_BYTES - len(extension.encode("utf-8"))
    return _clamp_to_budget(root, budget) + extension


# HFS+ reads the old Georgian capitals (U+10A0..U+10C5) and the modern
# letters (U+10D0..U+10F5) as one name. The case fold of the capitals is
# U+2D00..U+2D25, which the key maps to the modern letters.
_HFS_GEORGIAN = {0x2D00 + index: 0x10D0 + index for index in range(0x26)}


def _name_on_disk_key(filename):
    """
    Return the key two names share when some filesystem stores them as
    one file.

    Names are compared case-insensitively. ``os.path.normcase()`` is the
    identity on POSIX, so two attachments differing only in case were
    treated as distinct while APFS, exFAT and SMB collapse them onto one
    file: the second attachment silently overwrote the first.

    Trailing dots and spaces are ignored: Win32 drops them from the last
    component of a path, so ``evidence.pdf.`` and ``evidence.pdf`` are
    one file on Windows and on a share it serves, whatever system the
    parser runs on.

    The two normalization forms of a name are one key, and format
    characters (category ``Cf``: U+200C, U+FEFF) are left out: APFS
    reads both forms as one name and HFS+ ignores those characters; it
    also reads two Georgian alphabets as one (``_HFS_GEORGIAN``). A
    name of eleven accented letters has 2048 spellings; with a key that
    told them apart each one walked the candidates of the others on
    disk.

    Folding always costs at most a ``_1`` suffix; not folding costs
    evidence.

    Args:
        filename (str): sanitized basename

    Returns:
        the folded name
    """
    folded = normalize("NFD", normalize("NFD", filename).casefold())
    return "".join(
        char
        for char in folded.translate(_HFS_GEORGIAN)
        if category(char) != "Cf"
    ).rstrip(" .")


def _deduplicate_filename(filename, used_filenames):
    """
    Return a unique filename within one write_attachments() operation.

    Names are compared through ``_name_on_disk_key()``, on every system.

    Args:
        filename (str): sanitized basename
        used_filenames (dict): folded name -> last suffix already handed
            out for it, updated in place

    Returns:
        a basename not yet used in this batch
    """
    root, extension = _split_within_budget(filename)

    # Reserve room for the marker instead of appending past the limit:
    # write_sample() sanitizes again, and the clamp there would cut the
    # marker back off, collapsing distinct attachments onto one file.
    budget = (
        _MAX_FILENAME_BYTES
        - len(extension.encode("utf-8"))
        - _MAX_MARKER_BYTES
    )
    stem = _clamp_to_budget(root, budget)

    # Key on the stem the candidates are built from, not on the name as
    # sent. Long names differing only past the clamp share one candidate
    # namespace, so keying on the full name made each of them rescan the
    # whole occupied range: quadratic in the number of attachments.
    key = _name_on_disk_key(stem + extension)
    suffix = used_filenames.get(key, 0)
    candidate = filename

    while _name_on_disk_key(candidate) in used_filenames:
        suffix += 1
        candidate = f"{stem}_{suffix}{extension}"

    used_filenames[key] = suffix
    used_filenames.setdefault(_name_on_disk_key(candidate), 0)
    return candidate


def write_sample(binary, payload, path, filename):  # pragma: no cover
    """
    This function writes a sample on file system.

    Args:
        binary (bool): True if it's a binary file
        payload: payload of sample, in base64 if it's a binary
        path (string): path of file
        filename (string): name of file

    Raises:
        ValueError: if a binary payload is not valid base64
        MailParserPathError: if the file would land outside ``path``
    """
    # Resolve the bytes before creating the file, so a payload that cannot
    # be decoded or encoded leaves no truncated stub behind. Surrogates
    # produced by decoding the part are mapped back to the bytes they came
    # from rather than dropped.
    content = _attachment_bytes(binary, payload)

    filename = _disk_filename(filename)
    os.makedirs(path, exist_ok=True)

    base_path = os.path.realpath(path)
    sample = os.path.join(base_path, filename)
    resolved_sample = os.path.realpath(sample)

    try:
        contained = (
            os.path.commonpath((base_path, resolved_sample)) == base_path
        )
    except ValueError:
        contained = False

    if not contained or os.path.islink(sample):
        raise MailParserPathError(
            "Attachment path escapes the output directory"
        )

    with open(sample, "wb") as f:
        f.write(content)


def random_string(string_length=10):
    """Generate a random string of fixed length

    Keyword Arguments:
        string_length {int} -- String length (default: {10})

    Returns:
        str -- Random string
    """
    letters = string.ascii_lowercase
    return "".join(random.choice(letters) for _ in range(string_length))
