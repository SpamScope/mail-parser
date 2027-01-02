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

import base64
import email
import functools
import importlib.util
import ipaddress
import json
import logging
import re
from email import errors
from email.feedparser import BytesFeedParser
from itertools import islice

from mailparser.const import (
    ADDRESSES_HEADERS,
    COMPUTED_PARTS,
    EPILOGUE_DEFECTS,
)
from mailparser.dates import DateResult, date_diagnostics, parse_mail_date
from mailparser.epilogue import (
    EpilogueFeedParser,
    EpilogueLimitError,
    epilogue_spans,
)
from mailparser.exceptions import (
    MailParserRecursionError,
    MailParserUnexpectedError,
)
from mailparser.serialization import (
    SerializationBudget,
    SerializationLimitError,
)
from mailparser.utils import (
    _CHARSET_ERRORS,
    PARSER_ERROR_DETAIL_LIMIT,
    PARSER_ERROR_RAW_LIMIT,
    PASS_THROUGH_ERRORS,
    RECOVERING_POLICY,
    BytesMessage,
    RecoveringMessage,
    UnitGuard,
    _read_params,
    _safe_attachment_filename,
    _safe_remove,
    as_string_safe,
    bounded_lines,
    decode_header_part,
    extract_msg_convert,
    fetch_header,
    find_between,
    get_addresses,
    get_mail_keys,
    get_to_domains,
    literal_text,
    mime_boundary,
    mime_charset,
    mime_filename,
    mime_header_view,
    msgconvert,
    ported_string,
    random_string,
    receiveds_parsing,
    sender_ip_candidates,
    spurious_encoding_defect,
    stored_text,
    text_items,
    write_attachments,
)
from mailparser.uuencode import UuencodeRecovery

log = logging.getLogger(__name__)

_SURROGATES = re.compile("[\ud800-\udfff]")
# A line break that no white space follows: it would end a header. A
# CRLF is one break: the alternation tries it first and ``\r(?![\n \t])``
# never matches the CR of a CRLF fold.
_BARE_BREAK = re.compile(r"\r\n(?![ \t])|\r(?![\n \t])|\n(?![ \t])")
_EPILOGUE_CHARACTER_LIMIT = 8 * 1024**2
_EPILOGUE_PART_LIMIT = 4096
_UU_ENCODINGS = ("x-uuencode", "uuencode", "uue", "x-uue")
_KNOWN_ENCODINGS = (
    "",
    "7bit",
    "8bit",
    "binary",
    "quoted-printable",
    "base64",
    *_UU_ENCODINGS,
)
_INCOMPLETE_MULTIPART = (
    errors.NoBoundaryInMultipartDefect,
    errors.StartBoundaryNotFoundDefect,
    errors.CloseBoundaryNotFoundDefect,
)


def _attachment_entry(
    filename,
    payload,
    *,
    binary=True,
    content_type="application/octet-stream",
    content_id="",
    disposition="",
    charset=None,
    transfer_encoding="base64",
):
    """Use the same filename checks for MIME and recovered files."""
    try:
        safe_filename = _safe_attachment_filename(filename)
    except ValueError:
        safe_filename = None
    return {
        "filename": filename,
        "safe_filename": safe_filename,
        "payload": payload,
        "binary": binary,
        "mail_content_type": content_type,
        "content-id": content_id,
        "content-disposition": disposition,
        "charset": charset,
        "content_transfer_encoding": transfer_encoding,
    }


def _declared_encoding(metadata):
    """Keep the original declaration for the tree and containers."""
    value = metadata.get("content-transfer-encoding", "")
    return ported_string(value).strip().lower()


def _part_roles(metadata, *, named, container, inside_attachment, opaque):
    """Return file and body membership before generating a filename."""
    disposition = metadata.get_content_disposition()
    explicit = disposition not in (None, "inline")
    ambiguous = metadata.ambiguous_disposition
    if container:
        return named or explicit or ambiguous, False
    # RFC 2183 section 2.8 treats unknown dispositions as attachments.
    if explicit or opaque:
        return True, False
    primary = metadata.get_content_type() in ("text/plain", "text/html")
    if named or metadata.get_content_subtype() == "rtf":
        inline = disposition == "inline" and not inside_attachment
        return True, inline and primary
    maintype = metadata.get_content_maintype()
    if maintype == "multipart":
        # An incomplete multipart retains its diagnostic and body view.
        return ambiguous, True
    if maintype != "text":
        return True, False
    # A conflicting field adds a file view without changing the first
    # field's presentation, including other text subtypes.
    return ambiguous or not primary, True


def _fallback_filename(index, metadata, opaque, container):
    """Choose a safe fallback independently of the part's body role."""
    if container:
        return f"{random_string()}.txt"
    if metadata.get_content_subtype() == "rtf":
        return f"{random_string()}.rtf"
    if opaque or metadata.get_content_maintype() not in ("text", "multipart"):
        return f"part-{index}.bin"
    if metadata.get_content_disposition() not in (None, "inline"):
        return f"{random_string()}.txt"
    return f"part-{index}.txt"


def _container_payload(part, view, budget):
    """Keep a whole multipart entity or the enclosed message content."""
    budget.check(part)
    if view.get_content_maintype() == "multipart":
        return as_string_safe(part, budget=budget)
    chunks = [
        as_string_safe(child, budget=budget)
        for child in part.get_payload(decode=False)
    ]
    budget.spend(characters=sum(len(chunk) for chunk in chunks))
    return "".join(chunks)


def _blocks_inline(view):
    """Apply the enclosing part's disposition to its descendants."""
    disposition = view.get_content_disposition()
    return disposition not in (None, "inline") or (
        disposition != "inline" and bool(mime_filename(view))
    )


class _PartRecord:
    """What ``parse()`` learns about one MIME part, for the MIME tree.

    Kept small on purpose: the number of parts is chosen by the sender,
    and most callers never read the tree.
    """

    __slots__ = (
        "part",
        "view",
        "parent",
        "roles",
        "attachment",
        "size",
        "failed",
        "embeds_message",
    )

    def __init__(self, part, parent):
        self.part = part
        # The part the email package reads: the part itself when the
        # parser built it, a view of the caller's part otherwise.
        self.view = RecoveringMessage.reading(part)
        self.parent = parent
        self.roles = ()
        self.attachment = None
        self.size = None
        # True when ``parse()`` failed on the part, in the first walk
        # (its parsing is then skipped) or in the second: it is reported
        # there.
        self.failed = False
        self.embeds_message = False


def _walk_with_parents(message):
    """Yield every MIME part with the index of its enclosing part.

    Same order as ``Message.walk()``, parents before children, but without
    recursion: nesting depth is chosen by the sender.

    Args:
        message (email.message.Message): the root part

    Yields:
        tuple: the part and the index of its enclosing part, None for
        the root
    """
    yield message, None
    index = 0
    pending = (
        [(iter(message.get_payload()), 0)] if message.is_multipart() else []
    )
    while pending:
        children, parent = pending[-1]
        child = next(children, None)
        if child is None:
            pending.pop()
            continue
        index += 1
        yield child, parent
        if child.is_multipart():
            pending.append((iter(child.get_payload()), index))


class _EnclosingBoundaries:
    """Boundaries of the parts that enclose the part being walked.

    ``parse()`` walks the parts parents first.  An enclosing part is
    still open until the walk reaches a part that is not inside it, so
    the open ones are a stack that is popped on the way out and a dict
    that maps each boundary to the indices of the parts that declare it.
    Every part is pushed once and popped once, whatever the depth, which
    the sender chooses: a lookup per part is O(1) where climbing the
    parents would be O(depth).
    """

    def __init__(self):
        self._open = []
        self._by_boundary = {}

    def enter(self, index, parent, boundary):
        """Register a part that holds sub-parts and look for a clash.

        RFC 2046 section 5.1.1: the delimiter of a nested multipart must
        not appear within the material of the enclosing one.  The email
        package compares each line with ``--B`` followed by an optional
        ``--``, so ``B`` and ``B--`` both end the enclosing part ``B``,
        and ``B`` closes in the delimiter of an enclosing ``B--``.

        Args:
            index (int): index of the part in the walk.
            parent (int): index of its enclosing part, None for the root.
            boundary (str): its boundary, None when it declares none.

        Returns:
            int: the index of the innermost enclosing part whose
            delimiter a line of this part's delimiter matches, or None.
        """
        while self._open and self._open[-1][0] != parent:
            self._leave(*self._open.pop())
        clashes = []
        if boundary is not None:
            candidates = [boundary, boundary + "--"]
            if boundary.endswith("--"):
                candidates.append(boundary[:-2])
            for candidate in candidates:
                clashes += self._by_boundary.get(candidate, [])[-1:]
        self._open.append((index, boundary))
        if boundary is not None:
            self._by_boundary.setdefault(boundary, []).append(index)
        return max(clashes, default=None)

    def _leave(self, index, boundary):
        """Forget a part the walk has left."""
        if boundary is not None:
            indices = self._by_boundary[boundary]
            indices.pop()
            if not indices:
                del self._by_boundary[boundary]


def _forgets_parameters(function):
    """Empty the cache of decoded parameters when a function ends.

    The cache of ``utils._read_params()`` holds header values of the
    message, and must not keep them alive once the work that reads
    them is over, whether it returns or raises.

    Args:
        function (callable): a function that reads MIME parameters

    Returns:
        callable: the function, followed by the emptying of the cache
    """

    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        finally:
            _read_params.cache_clear()

    return wrapper


def _unexpected_errors_guarded(function):
    """Keep every failure of a computed value inside ``MailParserError``.

    The values read after ``parse()`` are computed from message content
    and can raise lazily.  An ``Exception`` that is not part of the
    documented hierarchy becomes ``MailParserUnexpectedError``, chained
    to the original; the traceback goes to the log, never to the text.
    ``MailParserError``, ``RecursionError`` and ``MemoryError`` keep their
    own handling and pass through.

    Args:
        function (callable): a method or the getter of a property

    Returns:
        callable: the function with the net around it
    """

    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except PASS_THROUGH_ERRORS:
            raise
        except Exception as exc:
            raise _unexpected_error(exc, function.__name__) from exc

    return wrapper


def _nesting_error():
    """Build the ``MailParserRecursionError`` for a message nested too deep.

    Returns:
        MailParserRecursionError: the one error every entry point raises
    """
    return MailParserRecursionError(
        "Message nesting too deep to parse "
        "(possible malicious multipart structure)"
    )


def _nesting_guarded(function):
    """Map a ``RecursionError`` of a method to ``MailParserRecursionError``.

    The email package and the epilogue recovery recurse once per nesting
    level, which a sender chooses.  ``MailParser(message)`` and a direct
    ``parse()`` run them without ``_parse_guarded()``, so the mapping
    sits on the method itself.

    Args:
        function (callable): a method

    Returns:
        callable: the function with the mapping around it
    """

    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except RecursionError as exc:
            raise _nesting_error() from exc

    return wrapper


def _unexpected_error(exc, stage):
    """Build the ``MailParserUnexpectedError`` for an unexpected exception.

    Args:
        exc (Exception): the exception that escaped
        stage (str): what was running, for the message and the log

    Returns:
        MailParserUnexpectedError: names the class of ``exc`` and a
        bounded copy of its message
    """
    log.error("Unexpected %s in %s", type(exc).__name__, stage, exc_info=exc)
    detail = literal_text(str(exc)[:PARSER_ERROR_DETAIL_LIMIT])
    return MailParserUnexpectedError(
        f"Unexpected {type(exc).__name__} in {stage}: {detail}"
    )


def _content_type_key(content_type):
    """Return a content type as a key of ``defects`` that encodes as UTF-8.

    A message parsed from a str can hold a lone surrogate in its content
    type, which would stay in the key and fail ``mail_json.encode()``.

    Args:
        content_type (str): content type of a part

    Returns:
        str: the content type with such surrogates made visible
    """
    return literal_text(content_type)


def _declared_content_type(part):
    """Return the Content-Type of a part as written, without the policy.

    Args:
        part (email.message.Message): the part

    Returns:
        str: the first Content-Type value, empty when there is none
    """
    return next(
        (
            value
            for name, value in part.raw_items()
            if name.lower() == "content-type"
        ),
        "",
    )


# Each line of ``_declared_headers()``: the two together stay within
# the bound of the ``raw`` of a failed unit.
_DECLARED_LINE_LIMIT = (PARSER_ERROR_RAW_LIMIT - 1) // 2


def _declared_headers(part):
    """Return the Content-Type and Content-Disposition of a part as written.

    The evidence a failed unit of a part keeps: the filename sits in
    either header.  First occurrences, read without the policy.  Each
    line is bounded on its own, so a long Content-Type cannot push the
    filename of the Content-Disposition out of the bounded ``raw`` of
    the guard.  A value that is not a str (an ``email.header.Header``
    of the caller) reads through ``stored_text()``: this runs outside
    the guard and never raises.

    Args:
        part (email.message.Message): the part

    Returns:
        BoundedText: the Content-Type value, then a
        ``Content-Disposition: ...`` line when the part has one, each
        only when present, escaped and bounded after escaping
    """
    found = {}
    for name, value in part.raw_items():
        found.setdefault(name.lower(), value)
    disposition = found.get("content-disposition")
    return bounded_lines(
        [
            stored_text(line)
            for line in (
                found.get("content-type"),
                None
                if disposition is None
                else f"Content-Disposition: {stored_text(disposition)}",
            )
            if line is not None
        ],
        _DECLARED_LINE_LIMIT,
    )


# Octets asked of a binary file object at a time.
_FEED_CHUNK = 8192


def _message_from_octets(fp, chunk):
    """
    Build a message from a binary file object, a chunk at a time.

    The octets are fed as they are read, so the message is never held
    whole next to its parsed form, and invalid header octets and MIME
    payload bytes are preserved: ``BytesParser.parse()`` would still
    translate CR and LF through its text wrapper.

    Only an empty read ends the stream. ``None``, which a non-blocking
    stream gives when it has no data yet, is refused by ``feed()``
    instead of ending the message early.

    Args:
        fp (file-like object): binary file object, read to its end
        chunk (bytes): the octets already read from ``fp``

    Returns:
        the ``BytesMessage`` parsed from ``chunk`` and the rest of ``fp``
    """
    parser = BytesFeedParser(_factory=BytesMessage, policy=RECOVERING_POLICY)
    while chunk != b"":
        parser.feed(chunk)
        chunk = fp.read(_FEED_CHUNK)
    return parser.close()


# Keys ``_make_mail()`` sets itself after walking the headers.  A sender can
# name a header after any of them, so they are skipped while collecting
# headers: otherwise ``mail["defects"]`` would hold a string from the wire
# instead of the list of parsed defects.
_RESERVED_MAIL_KEYS = frozenset(
    {
        "defects",
        "defects_categories",
        "has_defects",
        "address_header_defects",
        "received_header_defects",
        "date_header_defects",
        "return_path_header_defects",
        "header_decoding_defects",
        "payload_encoding_defects",
        "resource_limit_defects",
        "parser_error_defects",
    }
)


def parse_from_file_obj(fp):
    """
    Parsing email from a file-like object.

    Open the file in binary mode: a text file object has already
    decoded the octets of the message, see
    ``MailParser.from_file_obj()``.

    Args:
        fp (file-like object): file-like object of raw email

    Returns:
        Instance of MailParser with raw email parsed
    """
    return MailParser.from_file_obj(fp)


def parse_from_file(fp):
    """
    Parsing email from file.

    Args:
        fp (string): file path of raw email

    Returns:
        Instance of MailParser with raw email parsed
    """
    return MailParser.from_file(fp)


def parse_from_file_msg(fp):
    """
    Parsing email from file Outlook msg.

    Args:
        fp (string): file path of raw Outlook email

    Returns:
        Instance of MailParser with raw email parsed

    Raises:
        MailParserOSError: if no conversion backend is available, or
            the file is not a convertible email message
        MailParserOutlookError: if the ``extract-msg`` backend finds the
            file malformed; the library error is ``__cause__``
        MailParserRecursionError: if the message, or the ``.msg``
            itself, is nested too deeply
        OSError: if ``fp`` cannot be opened
    """
    return MailParser.from_file_msg(fp)


def parse_from_string(s):
    """
    Parsing email from string.

    Args:
        s (string): raw email

    Returns:
        Instance of MailParser with raw email parsed
    """
    return MailParser.from_string(s)


def parse_from_bytes(bt):
    """
    Parsing email from bytes. Only for Python 3

    Args:
        bt (bytes-like object): raw email as bytes-like object

    Returns:
        Instance of MailParser with raw email parsed
    """
    return MailParser.from_bytes(bt)


def get_timezone_offset_minutes(mail):
    """Read the exact local UTC offset from the first Date field.

    Args:
        mail (MailParser): parsed message.

    Returns:
        int or None: signed minutes east of UTC, or None if the date
        is unavailable or its local offset is unknown (e.g. -0000).
    """
    return mail._date_result.offset_minutes


class MailParser:
    """
    MailParser package provides a standard parser that understands
    most email document structures like official email package.
    MailParser handles the encoding of email and split the raw email for you.

    Headers:
    https://www.iana.org/assignments/message-headers/message-headers.xhtml
    """

    def __init__(self, message=None):
        """
        Init a new object from a message object structure.
        """
        self._message = message
        # Set before parse() so that __getattr__ is never reached for this
        # attribute — it resolves unknown names as headers instead of
        # raising AttributeError, which would recurse.
        self._header_index = {}
        self._stored_headers = {}
        if message is not None:
            log.debug(
                "All headers of emails: {}".format(", ".join(message.keys()))
            )
        self.parse()

    def __str__(self) -> str:
        if self.message:
            return str(self.subject)
        else:
            return str()

    @classmethod
    @_forgets_parameters
    def _parse_guarded(cls, build_message):
        """
        Build the email message and parse it, converting a ``RecursionError``
        into ``MailParserRecursionError``.

        Python's ``email`` parser recurses once per ``multipart/*`` nesting
        level, so a crafted deeply nested message would otherwise raise a bare
        ``RecursionError`` that escapes the ``MailParser*`` hierarchy and can
        crash the calling worker (an availability DoS on attacker-supplied
        input).

        Args:
            build_message (callable): zero-argument callable returning the
                ``email.message.Message`` to parse.

        Returns:
            Instance of MailParser.

        Any other ``Exception`` that is not a ``MailParserError`` becomes
        ``MailParserUnexpectedError``, chained to the original.

        Raises:
            MailParserRecursionError: if the message is nested too deeply.
            MailParserUnexpectedError: for any other unexpected failure.
        """
        try:
            message = build_message()
            return cls(message)
        except RecursionError as exc:
            raise _nesting_error() from exc
        except PASS_THROUGH_ERRORS:
            raise
        except Exception as exc:
            raise _unexpected_error(exc, "parsing") from exc

    @classmethod
    def from_file_obj(cls, fp):
        """
        Init a new object from a file-like object.
        Not for Outlook msg.

        A binary file object gives the octets of the message, parsed as
        ``from_file()`` parses them: a chunk at a time, with the result
        ``from_bytes()`` gives. A text file object has already
        decoded them with the encoding and the newline handling the
        caller opened it with: what it gives is parsed as
        ``from_string()`` parses it, and an 8-bit payload is no longer
        the octets of the message.

        Args:
            fp (file-like object): file-like object of raw email, opened
                in binary mode to keep the octets of the message

        Returns:
            Instance of MailParser
        """
        log.debug("Parsing email from file object")
        try:
            fp.seek(0)
        except OSError:
            # When stdout is a TTY it's a character device
            # and it's not seekable, you cannot seek in a TTY.
            pass
        finally:
            first = fp.read(_FEED_CHUNK)

        if isinstance(first, str):
            return cls.from_string(first + fp.read())
        return cls._parse_guarded(lambda: _message_from_octets(fp, first))

    @classmethod
    def from_file(cls, fp, is_outlook=False):
        """
        Init a new object from a file path without discarding octets.

        Args:
            fp (string): file path of raw email
            is_outlook (boolean): if True is an Outlook email

        Returns:
            Instance of MailParser
        """
        log.debug(f"Parsing email from file {fp!r}")

        def _build():
            try:
                with open(fp, "rb") as f:
                    return _message_from_octets(f, f.read(_FEED_CHUNK))
            finally:
                # ``fp`` is a temp file produced by the Outlook conversion;
                # remove it even if parsing raises, so failures do not leak
                # temp files.
                if is_outlook:
                    log.debug(f"Removing temp converted Outlook email {fp!r}")
                    _safe_remove(fp)

        return cls._parse_guarded(_build)

    @classmethod
    def from_file_msg(cls, fp):
        """
        Init a new object from a Outlook message file,
        mime type: application/vnd.ms-outlook

        Conversion backend precedence:
          1. ``extract-msg`` (pure Python, optional ``outlook`` extra).
          2. ``msgconvert`` external Perl tool — **deprecated** fallback,
             used only when ``extract-msg`` is not installed.

        Args:
            fp (string): file path of raw Outlook email

        Returns:
            Instance of MailParser

        Raises:
            MailParserOSError: if no conversion backend is available, or
                the file is not a convertible email message
            MailParserOutlookError: if the ``extract-msg`` backend finds
                the file malformed; the library error is ``__cause__``
            MailParserRecursionError: if the message, or the ``.msg``
                itself, is nested too deeply
            OSError: if ``fp`` cannot be opened
        """
        log.debug("Parsing email from file Outlook")

        if importlib.util.find_spec("extract_msg") is not None:
            f, _ = extract_msg_convert(fp)
        else:
            log.warning(
                "msgconvert backend is deprecated and will be removed "
                "in a future release. Install the pure-Python Outlook "
                "support with 'pip install mail-parser[outlook]'."
            )
            f, _ = msgconvert(fp)

        return cls.from_file(f, True)

    @classmethod
    def from_string(cls, s):
        """
        Init a new object from a string.

        Args:
            s (string): raw email

        Returns:
            Instance of MailParser
        """

        log.debug("Parsing email from string")
        return cls._parse_guarded(
            lambda: email.message_from_string(
                s, _class=RecoveringMessage, policy=RECOVERING_POLICY
            )
        )

    @classmethod
    def from_bytes(cls, bt):
        """
        Init a new object from bytes.

        Args:
            bt (bytes-like object): raw email as bytes-like object

        Returns:
            Instance of MailParser
        """
        log.debug("Parsing email from bytes")
        return cls._parse_guarded(
            lambda: email.message_from_bytes(
                bt, _class=BytesMessage, policy=RECOVERING_POLICY
            )
        )

    def _reset(self):
        """
        Reset the state of mail object.
        """
        log.debug("Reset all variables")

        self._date_result = DateResult()
        self._attachments = []
        self._fallback_attachments = []
        self._text_plain = []
        self._text_html = []
        self._text_not_managed = []
        self._defects = []
        self._defects_categories = set()
        self._has_defects = False
        self._mail = {}
        self._mail_partial = {}
        self._decoded_headers = {}
        self._header_decoding_defects = []
        self._payload_encoding_defects = []
        self._uuencode = UuencodeRecovery()
        self._recovered_attachments = {}
        self._resource_limit_defects = []
        self._parser_error_defects = []
        self._mime_tree = None
        self._tree_records = []
        self._structural_parts = 0
        self._listed_subparts = set()
        self._part_defects = {}
        self._header_index, self._stored_headers = self._build_header_index()
        self._record_return_path_defects()
        self._address_header_defects = []
        self._address_headers = {}
        for header in sorted(ADDRESSES_HEADERS):
            values = self._stored_headers.get(header, [])
            for occurrence, value in enumerate(values):
                diagnostics = []
                addresses = []
                with UnitGuard(
                    "address-header",
                    self._record_parser_error,
                    header=header,
                    occurrence=occurrence,
                    raw=value,
                ) as unit:
                    addresses = get_addresses(
                        value, defects=diagnostics, decode_names=True
                    )
                if unit.failed:
                    diagnostics.clear()
                if occurrence == 0:
                    self._address_headers[header] = addresses
                for defect in diagnostics:
                    defect.update(header=header, occurrence=occurrence)
                    self._address_header_defects.append(defect)
        if self._address_header_defects:
            self._has_defects = True
            self._defects_categories.add("AddressHeaderDefect")
            self._defects.append(
                {
                    "address-headers": [
                        f"AddressHeaderDefect: "
                        f"{d['header']}[{d['occurrence']}]: "
                        f"{d['reason']}"
                        for d in self._address_header_defects
                    ]
                }
            )
        self._date_header_defects = []
        occurrences = {}
        for name, raw in text_items(self.message) if self.message else []:
            header = name.lower()
            if header not in {"date", "resent-date"}:
                continue
            occurrence = occurrences.get(header, 0)
            occurrences[header] = occurrence + 1
            with UnitGuard(
                "date-header",
                self._record_parser_error,
                header=header,
                occurrence=occurrence,
                raw=raw,
            ):
                result = parse_mail_date(raw)
                diagnostics = date_diagnostics(result, raw, header, occurrence)
                if header == "date" and occurrence == 0:
                    self._date_result = result
                self._date_header_defects.extend(diagnostics)
        self._received_header_defects = []
        self._received = receiveds_parsing(
            [
                value
                for name, value in text_items(self.message)
                if name.lower() == "received"
            ]
            if self.message
            else [],
            defects=self._received_header_defects,
            date_defects=self._date_header_defects,
            on_error=self._record_parser_error,
        )
        if self._received_header_defects:
            self._has_defects = True
            self._defects_categories.add("ReceivedHeaderDefect")
            self._defects.append(
                {
                    "received-headers": [
                        f"ReceivedHeaderDefect: received[{d['occurrence']}]: "
                        f"{d['reason']}"
                        for d in self._received_header_defects
                    ]
                }
            )
        if self._date_header_defects:
            self._has_defects = True
            self._defects_categories.add("DateHeaderDefect")
            self._defects.append(
                {
                    "date-headers": [
                        f"DateHeaderDefect: {d['header']}[{d['occurrence']}]: "
                        f"{d['reason']}"
                        for d in self._date_header_defects
                    ]
                }
            )

    def _record_return_path_defects(self):
        """Record observable Return-Path anomalies without attribution.

        RFC 5321 section 4.4 recommends one field on delivery; RFC 5322
        sections 3.6.7 and 4.5.7 require angle brackets, including for
        a null path. Detect missing delimiters, not full mailbox syntax.
        The stored header index remains the source of all raw evidence.
        """
        values = self._stored_headers.get("return-path", [])
        self._return_path_header_defects = []
        summaries = []
        if len(values) > 1:
            self._return_path_header_defects.append(
                {
                    "header": "return-path",
                    "reason": "multiple-return-path",
                    "occurrences": len(values),
                }
            )
            summaries.append("ReturnPathHeaderDefect: multiple-return-path")
        for occurrence, value in enumerate(values):
            if "<" in value and ">" in value:
                continue
            self._return_path_header_defects.append(
                {
                    "header": "return-path",
                    "reason": "invalid-return-path",
                    "detail": "missing-angle-brackets",
                    "occurrence": occurrence,
                }
            )
            summaries.append(
                f"ReturnPathHeaderDefect: return-path[{occurrence}]: "
                "missing-angle-brackets"
            )
        if summaries:
            self._has_defects = True
            self._defects_categories.add("ReturnPathHeaderDefect")
            self._defects.append({"return-path-headers": summaries})

    def _record_parser_error(self, defect):
        """Record a unit that failed unexpectedly, as a defect.

        The sink of every ``UnitGuard``: the failure becomes evidence in
        ``parser_error_defects`` and in the defect metadata, so a unit
        that vanished is never silent.

        Args:
            defect (dict): the entry for ``parser_error_defects``
        """
        self._parser_error_defects.append(defect)
        self._has_defects = True
        self._defects_categories.add("ParserErrorDefect")
        part = defect["part"]
        if part is None:
            where = f"{defect['header']}[{defect['occurrence']}]"
        else:
            self._record_part_category(part, "ParserErrorDefect")
            where = f"part {part}"
            if defect["header"] is not None:
                where += f", {defect['header']}[{defect['occurrence']}]"
        self._defects.append(
            {
                "parser-errors": [
                    f"ParserErrorDefect: {defect['unit']} {where}: "
                    f"{defect['exception']}"
                ]
            }
        )
        for mail in (self._mail, self._mail_partial):
            if mail:
                self._set_defect_keys(mail)

    def _set_defect_keys(self, mail):
        """Write the parser errors and the defect summary into a mail.

        Used when the mail is built and again when a unit fails after
        that, such as an entry of ``mime_tree``, which is read on first
        use: ``mail`` and ``mail_json`` must say what ``has_defects``
        says.

        Args:
            mail (dict): ``_mail`` or ``_mail_partial``
        """
        if self.parser_error_defects:
            mail["parser_error_defects"] = self.parser_error_defects
        mail["has_defects"] = self.has_defects
        if self.has_defects:
            mail["defects"] = self.defects
            mail["defects_categories"] = list(self.defects_categories)

    def _build_header_index(self):
        """
        Index policy values and stored fields by lowercased name.

        ``Message.get_all()`` is a linear scan of the header list, so the
        one call per distinct header name made by ``_make_mail()`` and
        ``headers`` costs O(distinct x total).  Header names are chosen by
        the sender and are free to generate, which turns that quadratic
        term into a denial of service (CWE-407): before this index, 16,000
        distinct names cost ~5.8 s of CPU against ~0.06 s for 32,000
        repeats of a single name.  Indexing once makes every lookup O(1).

        A value is fetched through the policy of the message, as
        ``Message.items()`` does.  Only a message of the caller can hold
        a lone surrogate that its policy refuses; ``fetch_header()``
        reads such a value through ``RECOVERING_POLICY``, so that no
        reader of the index raises.

        A policy may unfold, decode or replace octets. Keep stored
        text for raw JSON and address parsing separate from the
        policy values used for Received trust checks.

        Returns:
            tuple: mappings to policy values and to stored text
        """
        index = {}
        stored = {}
        if self.message:
            policy = self.message.policy
            for name, raw in self.message.raw_items():
                key = name.lower()
                value = fetch_header(policy, name, raw)
                index.setdefault(key, []).append(value)
                stored.setdefault(key, []).append(stored_text(raw))
        return index, stored

    def _header_value(self, name):
        """
        Return the value of a header named exactly ``name``.

        This is the resolver for names that come off the wire.
        ``_make_mail()`` and ``headers`` iterate the sender's header names,
        so it does two things that ``__getattr__`` must not do here.

        It performs **no attribute lookup**.  ``getattr(self, name)`` would
        let the sender choose which attribute is read, because Python
        resolves real class attributes before ``__getattr__``: a ``Parse:``
        header stored a bound method in the parsed mail and ``mail_json``
        raised ``TypeError`` (CWE-407), and a ``Headers_json:`` header
        re-entered the ``headers`` property until the stack was exhausted.

        It also performs **no name rewriting**: the name is looked up
        literally, with no ``_``/``-`` folding and no ``_json`` / ``_raw``
        suffix handling.  Those conveniences exist for the caller's benefit
        and are actively harmful on a sender-chosen name — ``Subject_json:``
        would report the value of ``Subject`` and drop its own (CWE-436),
        and each ``_json`` suffix re-serialized the previous result, so
        ``X_json_json...`` bought one doubling of the output per five input
        bytes: a 148-byte header produced a 536 MB string (CWE-405).

        Args:
            name (string): header name exactly as it appears in the message

        Returns:
            list of (name, address) tuples for the address headers,
            otherwise the decoded header value (str, or list when the
            header repeats), or an empty str when the header is absent
        """
        name_header = name.lower()

        # object headers
        if name_header in ADDRESSES_HEADERS:
            # First-occurrence semantics are preserved; all occurrences
            # are inspected once for diagnostics during reset.
            parsed_addresses = self._address_headers.get(name_header, [])

            # Display words were decoded once while lexical context was
            # available. A quoted encoded-looking name must stay literal.
            return [
                ("" if name == email_addr else name, email_addr)
                for name, email_addr in parsed_addresses
                if email_addr
            ]

        # others headers
        values = self._decoded_headers.get(name_header, [])
        if len(values) == 1:
            return values[0]
        return values if values else ""

    def _record_part_category(self, part_index, category):
        """Record a defect category for the message and for one MIME part.

        Args:
            part_index (int): position of the part in the MIME tree
            category (str): defect category name
        """
        self._defects_categories.add(category)
        self._part_defects.setdefault(part_index, set()).add(category)

    def _decode_part_headers(self, part, part_index):
        """Inspect each header occurrence once, retaining literal failures."""
        occurrences = {}
        for name, value in text_items(part):
            header = name.lower()
            occurrence = occurrences.get(header, 0)
            occurrences[header] = occurrence + 1
            if header in ADDRESSES_HEADERS:
                continue
            diagnostics = []
            with UnitGuard(
                "header-decoding",
                self._record_parser_error,
                header=header,
                occurrence=occurrence,
                part=part_index,
                raw=value,
            ) as unit:
                source = value
                if header == "subject":
                    # RFC 5322 2.2.3, plus LF-only local message copies.
                    # Before decoding: encoded newlines are not wire folds.
                    source = re.sub(r"\r?\n(?=[ \t])", "", value)
                decoded = decode_header_part(source, defects=diagnostics)
                if source != value and any(d.failed for d in diagnostics):
                    # Failed decoding retains the complete original evidence.
                    diagnostics.clear()
                    decoded = decode_header_part(value, defects=diagnostics)
            if unit.failed:
                # The value as written, never a decoded prefix.
                diagnostics.clear()
                decoded = literal_text(value).strip()
            if part_index == 0:
                self._decoded_headers.setdefault(header, []).append(decoded)
            for diagnostic in diagnostics:
                self._header_decoding_defects.append(
                    {
                        "reason": diagnostic.reason,
                        "raw": diagnostic.raw,
                        "header": header,
                        "occurrence": occurrence,
                        "part": part_index,
                        "recovered": True,
                    }
                )
                self._has_defects = True
                self._record_part_category(part_index, "HeaderDecodeDefect")
                self._defects.append(
                    {
                        "header-decoding": [
                            f"HeaderDecodeDefect: part {part_index}, "
                            f"{header}[{occurrence}]: {diagnostic.detail}"
                        ]
                    }
                )

    def _append_defects(self, part, part_content_type, part_index):
        """
        Add new defects and defects categories to object attributes.

        The defects are a list of all the problems found
        when parsing this message.

        Args:
            part (string): mail part
            part_content_type (string): content type of part
            part_index (int): position of the part in the MIME tree
        """

        part_defects = {}

        for e in part.defects:
            # A caller's message may already carry the feed parser's
            # false positive for a commented identity encoding.
            if spurious_encoding_defect(part, e):
                continue
            defects = f"{e.__class__.__name__}: {e.__doc__}"
            self._record_part_category(part_index, e.__class__.__name__)
            part_defects.setdefault(
                _content_type_key(part_content_type), []
            ).append(defects)
            log.debug(f"Added defect {defects!r}")

        # Tag mail with defect
        if part_defects:
            self._has_defects = True

            # Save all defects
            self._defects.append(part_defects)

    def _record_container_limit(self, part_index, filename):
        """Diagnose an omitted copy without fabricating an empty attachment."""
        self._record_mime_limit(
            part_index,
            filename,
            "container-serialization-limit",
            "container representation omitted; original MIME part and "
            "child recovery retained",
        )

    def _record_mime_limit(self, part_index, filename, reason, detail):
        """Record omitted MIME output and keep the original evidence."""
        self._has_defects = True
        self._record_part_category(part_index, "ResourceLimitDefect")
        self._resource_limit_defects.append(
            {
                "reason": reason,
                "part": part_index,
                "filename": filename,
                "recovered": False,
            }
        )
        self._defects.append(
            {
                "mime-resources": [
                    f"ResourceLimitDefect: part {part_index}; {detail}"
                ]
            }
        )

    def _make_mail(self, complete=True):
        """
        This method assigns the right values to all tokens of email.
        Returns a parsed object

        Keyword Arguments:
            complete {bool} -- If True returns all mails parts
                                (default: {True})

        Returns:
            dict -- Parsed email object
        """

        mail = {}
        keys = get_mail_keys(self.message, complete)

        for i in keys:
            log.debug(f"Getting header or part {i!r}")
            if i in _RESERVED_MAIL_KEYS:
                # A header of this name would shadow the defect metadata
                # below with a value of a different type.  Still reachable
                # by the caller as ``parser.<name>_raw``.
                continue
            # Only the computed parts are our own names and may be reached
            # through attribute access; every other key is a header name
            # chosen by the sender — see _header_value().
            value = (
                getattr(self, i)
                if i in COMPUTED_PARTS
                else self._header_value(i)
            )
            if value:
                mail[i] = value

        if self.address_header_defects:
            mail["address_header_defects"] = self.address_header_defects
        if self.received_header_defects:
            mail["received_header_defects"] = self.received_header_defects
        if self.date_header_defects:
            mail["date_header_defects"] = self.date_header_defects
        if self.return_path_header_defects:
            mail["return_path_header_defects"] = (
                self.return_path_header_defects
            )
        if self.header_decoding_defects:
            mail["header_decoding_defects"] = self.header_decoding_defects
        if self.payload_encoding_defects:
            mail["payload_encoding_defects"] = self.payload_encoding_defects
        if self.resource_limit_defects:
            mail["resource_limit_defects"] = self.resource_limit_defects

        self._set_defect_keys(mail)

        return mail

    def _decode_body_payload(self, part, payload, charset, part_index):
        """Decode body text from original bytes and report charset recovery.

        ``payload`` is the part's content after transfer decoding.
        """
        cte = part.transfer_encoding().mechanism
        if not cte or cte in ("7bit", "8bit"):
            # get_payload(False) already applies a lossy charset decode.
            # The stored payload distinguishes Unicode string input from
            # bytes carried by the stdlib as ASCII plus surrogateescape.
            raw_text = part._payload
            if isinstance(raw_text, str):
                try:
                    raw_text.encode("utf-8")
                except UnicodeEncodeError:
                    pass
                else:
                    return raw_text

        if not payload:
            return ""
        try:
            text = payload.decode(charset)
            # Some Python codecs can produce lone surrogates. Such a
            # value is not Unicode text and breaks UTF-8 JSON/CLI sinks.
            text.encode("utf-8")
        except _CHARSET_ERRORS:
            try:
                text = payload.decode("utf-8")
                recovery = "decoded with utf-8"
            except UnicodeDecodeError:
                text = payload.decode("utf-8", "replace")
                recovery = "decoded with utf-8 replacement characters"
            self._has_defects = True
            self._record_part_category(part_index, "CharsetDecodeDefect")
            self._defects.append(
                {
                    _content_type_key(part.get_content_type()): [
                        f"CharsetDecodeDefect: part {part_index}, "
                        f"charset {charset!r} failed; {recovery}. "
                        "Original bytes remain in the MIME part."
                    ]
                }
            )
        # NFC can turn a Greek question mark into a CSS semicolon
        # or combine an HTML delimiter with a following mark.
        return text

    def _utf8_payload(self, payload, content_type, part_index, *, binary):
        """Return an attachment payload that encodes as UTF-8.

        A str given to ``parse_from_string()`` can carry surrogates that
        stand for no octet (``\\ud800``), and bytes give surrogate
        escapes for the octets that are not UTF-8.  They reach the
        payload of a base64 attachment as the wire text, and of an
        attached container through the flattening of its parts.  A
        surrogate is no Unicode scalar value (RFC 3629 section 3), so
        the value would break ``mail_json`` and every consumer that
        encodes it; the original remains in ``message``.

        A base64 payload gets U+FFFD for each surrogate.  It is outside
        the base64 alphabet (RFC 2045 section 6.8), which every lenient
        decoder skips, so a consumer decodes the same octets that
        ``write_attachments()`` writes.  An escape such as ``\\udabc``
        is not an option there: ``u``, ``d`` and the hex digits are
        base64 characters and would change those octets.

        The text of a container whose surrogates all stand for octets,
        which is what a message parsed from bytes carries, becomes the
        base64 of those octets and the attachment is published as binary:
        ``write_attachments()`` then writes the octets the recipient
        received, and the hash of the file is the hash of the wire.  Only
        a surrogate that stands for no octet, from a str, is shown as
        ``literal_text()`` shows a header: ``\\xNN`` for an escaped octet,
        ``\\uXXXX`` otherwise.  The octets remain in ``message`` in every
        case.

        Args:
            payload (str): payload as the attachment stores it
            content_type (str): content type of the part
            part_index (int): position of the part in the MIME tree
            binary (bool): True when the payload is base64 text

        Returns:
            tuple[str, bool]: the payload, or its replacement when it is
            not UTF-8, and whether it is base64 text
        """
        try:
            payload.encode("utf-8")
        except UnicodeEncodeError:
            pass
        else:
            return payload, binary
        count = len(_SURROGATES.findall(payload))
        if binary:
            payload = _SURROGATES.sub("\ufffd", payload)
            shown = "U+FFFD, outside the base64 alphabet"
        else:
            try:
                octets = payload.encode("utf-8", "surrogateescape")
            except UnicodeEncodeError:
                payload = literal_text(payload)
                shown = "an escape or the UTF-8 text of their octets"
            else:
                payload = base64.b64encode(octets).decode("ascii")
                binary = True
                shown = "the base64 of their octets, as a binary attachment"
        self._record_payload_defect(
            content_type,
            part_index,
            f"{count} surrogate code point(s) are not UTF-8",
            shown,
        )
        return payload, binary

    def _record_payload_defect(self, content_type, part_index, subject, shown):
        """Record a ``PayloadEncodingDefect`` on a part.

        Args:
            content_type (str): content type of the part
            part_index (int): position of the part in the MIME tree
            subject (str): the encoding problem
            shown (str): how the parser represents the payload
        """
        self._has_defects = True
        self._record_part_category(part_index, "PayloadEncodingDefect")
        self._defects.append(
            {
                _content_type_key(content_type): [
                    f"PayloadEncodingDefect: part {part_index}, {subject}; "
                    f"shown as {shown}. Original bytes remain in the MIME "
                    "part."
                ]
            }
        )

    def _check_wire_surrogates(self, view, content_type, part_index):
        """Report a text payload the email package rewrites to decode it.

        ``get_payload(decode=True)`` encodes a str payload to ASCII with
        ``surrogateescape`` and, when that fails, the whole text with
        ``raw-unicode-escape``: a code point from U+0080 to U+00FF
        (``\\xe9`` from a str given to ``parse_from_string()``) becomes
        one Latin-1 octet, any other (``\\u20ac``, a surrogate that
        stands for no octet such as ``\\ud800``, and an octet escape
        ``\\udce9`` as well) becomes the ASCII text of its escape, in
        a base64 attachment and in a body alike, with nothing recorded,
        and the hash differs from the one of the same message parsed
        from bytes.  The fallback is deterministic, and
        ``literal_text()`` shows a surrogate the same way, so the value
        is kept and the rewrite is reported instead.  Text that is
        ASCII and octet escapes encodes as it is and is no defect.  The
        stored text is tested, as ``get_payload(decode=True)`` tests it:
        the declared charset, which ``decode=False`` applies, can make
        surrogates from plain ASCII (``utf-7``).  One ``encode`` is the
        whole test of a payload that is ASCII and escapes; only a
        failure scans the text, once.

        Args:
            view (email.message.Message): a part that is not a container
            content_type (str): content type of the part
            part_index (int): position of the part in the MIME tree
        """
        text = view._payload
        if not isinstance(text, str):
            return
        try:
            text.encode("ascii", "surrogateescape")
        except UnicodeEncodeError:
            # Counted without one str per code point: an attacker-sized
            # text of escapes would cost that much memory.
            ascii_count = len(text.encode("ascii", "ignore"))
            total = len(text) - ascii_count
            octets = len(text.encode("latin-1", "ignore")) - ascii_count
            shown = " and ".join(
                f"{count} {kind}"
                for count, kind in (
                    (octets, "Latin-1 octet(s) (U+0080..U+00FF)"),
                    (
                        total - octets,
                        "\\uXXXX or \\UXXXXXXXX escape(s) (every other "
                        "code point, surrogates included)",
                    ),
                )
                if count
            )
            self._record_payload_defect(
                content_type,
                part_index,
                f"{total} non-ASCII code point(s) are not octets of the wire",
                f"{shown}, as the email package decodes them",
            )

    def _recover_uuencode(self, view, index, primary):
        """Publish independently decoded blocks once per source leaf."""
        if not isinstance(view._payload, str):
            return
        result = self._uuencode.scan(view._payload)
        if result is None:
            return

        first = len(self._attachments)
        for filename, octets in result.files:
            item = _attachment_entry(
                literal_text(filename),
                base64.b64encode(octets).decode("ascii"),
            )
            item.update(
                recovered=True,
                recovery_method="uuencode-additional-block",
                source_part=index,
            )
            self._attachments.append(item)
        if result.files:
            self._recovered_attachments[index] = list(
                range(first, len(self._attachments))
            )
            if primary is not None:
                self._attachments[primary]["recovered"] = False

        self._record_payload_defect(
            view.get_content_type(),
            index,
            result.detail,
            "transfer decoder output",
        )
        self._payload_encoding_defects.append(
            {
                "part": index,
                "reason": (
                    "uuencode-multiple-blocks"
                    if result.blocks_found > 1
                    else "uuencode-framing"
                ),
                "blocks_found": result.blocks_found,
                "blocks_recovered": len(result.files),
                "residual_text": literal_text("".join(result.excerpts)),
                "truncated": result.truncated,
                "recovered": bool(result.files),
            }
        )
        if result.limited:
            self._record_mime_limit(
                index,
                None,
                "uuencode-recovery-limit",
                "additional uuencode file or byte limit reached",
            )

    @staticmethod
    def _embedded_headers(part):
        """Return the literal From, Subject and Date of an embedded message.

        First occurrences, read from the raw header list: the decoded view
        of the email package replaces octets it cannot decode.

        Args:
            part (email.message.Message): root part of the embedded message

        Returns:
            dict: header name to its literal value, None when absent
        """
        headers = dict.fromkeys(("from", "subject", "date"))
        for name, raw in part.raw_items():
            header = name.lower()
            if header in headers and headers[header] is None:
                headers[header] = literal_text(raw)
        return headers

    @staticmethod
    def _decoded_size(part):
        """Return the octets of a leaf after transfer decoding.

        Decoding reports its defects on the part.  They are discarded
        here: measuring a part must not change what a later ``parse()``
        of the same message reports.

        Args:
            part (email.message.Message): a part that is not a container

        Returns:
            int: number of octets
        """
        known_defects = len(part.defects)
        octets = part.get_payload(decode=True)
        del part.defects[known_defects:]
        return len(octets or b"")

    @_forgets_parameters
    def _build_mime_tree(self):
        """Describe every MIME part as declared on the wire.

        ``parse()`` keeps one small record per part; the entries are built
        from them on first use, so a caller that never reads the tree does
        not pay for it.  One pass over a flat list: no recursion, whatever
        nesting the sender chose.  Each entry is one unit: a part whose
        description fails keeps a minimal entry and a
        ``ParserErrorDefect``, as it keeps its place in ``parse()``.

        Returns:
            list of dict: the entries of ``mime_tree``
        """
        tree = []
        for index, record in enumerate(self._tree_records):
            with UnitGuard(
                "mime-part",
                self._record_tree_failure(record),
                part=index,
                raw=_declared_headers(record.part),
            ) as unit:
                entry = self._mime_entry(index, record, tree)
            if unit.failed:
                entry = self._minimal_entry(index, record, tree)
            tree.append(entry)
        for index, positions in self._recovered_attachments.items():
            tree[index]["recovered_attachments"] = positions
        return tree

    def _record_tree_failure(self, record):
        """Return the sink of the guard of one entry of the tree.

        ``parse()`` records a part that failed there; a second
        ``ParserErrorDefect`` for the same part would count one failing
        phase twice.

        Args:
            record (_PartRecord): the part

        Returns:
            callable: the sink, which ignores a part ``parse()`` reported
        """

        def sink(defect):
            if not record.failed:
                self._record_parser_error(defect)
                # A pass-through error on a later entry discards the
                # tree; the rebuild must not record this one again.
                record.failed = True

        return sink

    def _mime_entry(self, index, record, tree):
        """Describe one MIME part.

        Args:
            index (int): position of the part in the MIME tree
            record (_PartRecord): what ``parse()`` kept of the part
            tree (list of dict): the entries built so far

        Returns:
            dict: the entry of ``mime_tree``
        """
        part = record.part
        metadata, _ = mime_header_view(record.view)
        recovered = index >= self._structural_parts
        is_container = part.is_multipart()
        parent = record.parent
        embedded = (
            parent is not None and self._tree_records[parent].embeds_message
        )
        size = record.size
        if size is None and not is_container:
            # A base64 attachment is published as wire text, so
            # parsing never decoded it.
            size = self._decoded_size(record.view)
        return {
            "index": index,
            "parent": record.parent,
            "depth": 0
            if record.parent is None
            else tree[record.parent]["depth"] + 1,
            "content_type": ported_string(metadata.get_content_type()),
            "content_type_raw": metadata.get("content-type"),
            "content_transfer_encoding": _declared_encoding(metadata) or None,
            "charset": mime_charset(metadata),
            "content_disposition": metadata.get_content_disposition(),
            "filename": decode_header_part(mime_filename(metadata)) or None,
            "content_id": ported_string(metadata.get("content-id")) or None,
            "boundary": mime_boundary(metadata)
            if record.view.get_content_maintype() == "multipart"
            else None,
            "size": size,
            "roles": ["container", *record.roles]
            if is_container
            else list(record.roles),
            "attachment": record.attachment,
            "defects": sorted(self._part_defects.get(index, ())),
            "recovered": recovered,
            "embedded_headers": self._embedded_headers(part)
            if embedded
            else None,
        }

    def _minimal_entry(self, index, record, tree):
        """Describe a part whose entry could not be built.

        Only what needs no helper that failed: the position, the
        enclosing part, the Content-Type as written and the defects of
        the part, ``ParserErrorDefect`` among them.

        Args:
            index (int): position of the part in the MIME tree
            record (_PartRecord): what ``parse()`` kept of the part
            tree (list of dict): the entries built so far

        Returns:
            dict: the entry of ``mime_tree``, every other value empty
        """
        declared = (
            literal_text(stored_text(_declared_content_type(record.part)))
            or None
        )
        return {
            "index": index,
            "parent": record.parent,
            "depth": 0
            if record.parent is None
            else tree[record.parent]["depth"] + 1,
            "content_type": declared,
            "content_type_raw": declared,
            "content_transfer_encoding": None,
            "charset": None,
            "content_disposition": None,
            "filename": None,
            "content_id": None,
            "boundary": None,
            "size": None,
            "roles": ["container"] if record.part.is_multipart() else [],
            "attachment": None,
            "defects": sorted(self._part_defects.get(index, ())),
            "recovered": index >= self._structural_parts,
            "embedded_headers": None,
        }

    @_nesting_guarded
    @_unexpected_errors_guarded
    @_forgets_parameters
    def parse(self):
        """
        This method parses the raw email and makes the tokens.

        Returns:
            Instance of MailParser with raw email parsed
        """

        # Reset first, so every attribute exists even when there is nothing
        # to parse.  Otherwise a property reading an unset attribute raises
        # AttributeError, which __getattr__ silently answers as an absent
        # header, and the caller sees "" instead of a failure.
        self._reset()

        # ``Message.__len__`` is the header count, so a message with no
        # headers at all is falsy: test against None, or a body-only
        # message parses to nothing and reports no defect.
        if self.message is None:
            return self

        parts = []  # Normal parts plus defects
        serialization_parts = []
        attachment_descendants = set()

        # walk all mail parts to search defects
        for p, parent in _walk_with_parents(self.message):
            index = len(parts)
            record = _PartRecord(p, parent)
            inside_attachment = p in attachment_descendants
            parts.append((p, inside_attachment))
            self._tree_records.append(record)
            serialization_parts.append(p)
            blocks_inline = self._prepare_part(record, index)
            if p.is_multipart() and (inside_attachment or blocks_inline):
                attachment_descendants.update(p.get_payload())

        self._structural_parts = len(parts)

        # The walk of enclosing boundaries runs before the recovery,
        # which needs the clashes: recovered parts are no entries of it.
        enclosing = _EnclosingBoundaries()
        clashes = [
            self._enter_enclosing(i, p, enclosing)
            for i, (p, _) in enumerate(parts)
        ]

        self._recover_epilogues(parts, clashes, serialization_parts)

        budget = SerializationBudget(serialization_parts)
        # walk all mail parts
        for i, (p, inside_attachment) in enumerate(parts):
            outputs = (
                self._attachments,
                self._fallback_attachments,
                self._text_plain,
                self._text_html,
                self._text_not_managed,
            )
            sizes = [len(output) for output in outputs]
            clash = clashes[i] if i < len(clashes) else None
            if self._tree_records[i].failed:
                continue
            with UnitGuard(
                "mime-part",
                self._record_parser_error,
                part=i,
                raw=_declared_headers(p),
            ) as unit:
                self._parse_part(i, p, inside_attachment, budget, clash)
            if unit.failed:
                # The part contributes no attachment and no text.
                for output, size in zip(outputs, sizes):
                    del output[size:]
                self._tree_records[i].attachment = None
                self._tree_records[i].roles = ()
                self._tree_records[i].failed = True

        # Parsed object mail with all parts
        self._mail = self._make_mail()

        # Parsed object mail with mains parts
        self._mail_partial = self._make_mail(complete=False)

    def _message_class(self):
        """The class every part the parser builds for this message has.

        A message from bytes is made of ``BytesMessage`` parts, one from
        a str of ``RecoveringMessage`` parts; a part rebuilt from an
        epilogue must be of the same class so that it reads boundaries
        as its siblings do.  A plain ``Message`` of the caller carries no
        marker, and its class is never used: the parser builds only
        ``RecoveringMessage`` parts.
        """
        root = self.message
        if isinstance(root, RecoveringMessage):
            return type(root)
        return RecoveringMessage

    def _prepare_part(self, record, index):
        """Collect defects and guard the part's disposition assessment."""
        part = record.part
        blocks_inline = False
        with UnitGuard(
            "mime-part",
            self._record_parser_error,
            part=index,
            raw=_declared_headers(part),
        ) as unit:
            content_type = record.view.get_content_type()
            record.embeds_message = (
                content_type.startswith("message/")
                and content_type != "message/delivery-status"
            )
            self._append_defects(part, content_type, index)
            # RFC 2183 section 2.9 applies disposition to the descendants.
            blocks_inline = part.is_multipart() and _blocks_inline(record.view)
        record.failed = unit.failed
        return blocks_inline or unit.failed

    def _recover_epilogues(self, parts, clashes, serialization_parts):
        """Give existing clash recovery precedence over a continuation."""
        legacy = bool(self.defects_categories & EPILOGUE_DEFECTS)
        if legacy:
            recovered = self._recover_close_clashes(
                parts, clashes, serialization_parts
            )
            if 0 in recovered:
                return

        root = self._tree_records[0]
        epilogue = root.part.epilogue
        if not isinstance(epilogue, str) or not epilogue:
            return
        view = root.view
        boundary = view.get_boundary()
        if boundary is None:
            return
        root_clash = 0 in clashes
        if (
            not root_clash
            and view.is_multipart()
            and view.get_content_maintype() == "multipart"
            and self._recover_continuation(
                parts, serialization_parts, epilogue, boundary
            )
        ):
            return

        if legacy and (root_clash or not boundary):
            hidden = find_between(
                epilogue, "--" + boundary, "--" + boundary + "--"
            )
            if hidden is not None:
                self._recover_part(
                    parts, serialization_parts, hidden, 0, 0, hidden
                )

    def _recover_continuation(
        self, parts, serialization_parts, epilogue, boundary
    ):
        """Recover disjoint MIME entities and report one diagnostic at root."""
        root = self._tree_records[0]
        default_type = (
            "message/rfc822"
            if root.view.get_content_type() == "multipart/digest"
            else "text/plain"
        )
        inside_attachment = root.failed or _blocks_inline(root.view)
        characters = _EPILOGUE_CHARACTER_LIMIT
        nodes = _EPILOGUE_PART_LIMIT
        recognized = False
        partial = False
        recovered = 0
        limited = False
        for start, end in epilogue_spans(epilogue, boundary):
            recognized |= start is not None
            if start is None or end is None:
                partial = True
                continue
            characters -= end - start
            if characters < 0 or nodes == 0:
                limited = True
                break

            text = epilogue[start:end]
            with UnitGuard(
                "epilogue-recovery",
                self._record_parser_error,
                part=0,
                raw=text,
            ) as unit:
                reader = EpilogueFeedParser(
                    self._message_class(),
                    RECOVERING_POLICY,
                    nodes,
                    characters,
                    default_type,
                )
                try:
                    reader.feed(text)
                    recovered_part = reader.close()
                except (EpilogueLimitError, RecursionError):
                    limited = True
                    break
                finally:
                    nodes = reader.remaining
                    characters = reader.remaining_characters
                partial |= self._append_continuation(
                    parts,
                    serialization_parts,
                    recovered_part,
                    inside_attachment,
                )
                recovered += 1
            partial |= unit.failed

        if recognized:
            self._has_defects = True
            self._record_part_category(0, "MimeEpilogueDefect")
            detail = f"{recovered} MIME entities recovered"
            if limited:
                detail += "; recovery stopped at the work limit"
                self._record_mime_limit(
                    0,
                    None,
                    "epilogue-recovery-limit",
                    "epilogue recovery stopped; original epilogue retained",
                )
            elif partial:
                detail += "; recovery incomplete"
            self._defects.append(
                {"mime-epilogue": [f"MimeEpilogueDefect: part 0; {detail}"]}
            )
        return recognized

    def _append_continuation(
        self, parts, serialization_parts, part, inside_attachment
    ):
        """Append a recovered subtree and report incomplete multiparts."""
        first = len(parts)
        enclosed = [inside_attachment]
        records = []
        recovered = []
        for node, parent in _walk_with_parents(part):
            inside = enclosed[0 if parent is None else parent + 1]
            record = _PartRecord(node, 0 if parent is None else first + parent)
            blocks_inline = self._prepare_part(record, first + len(records))
            enclosed.append(inside or blocks_inline)
            records.append(record)
            recovered.append((node, inside))
        parts.extend(recovered)
        self._tree_records.extend(records)
        serialization_parts.extend(node for node, _ in recovered)
        self._listed_subparts.update(range(first, len(parts)))
        return any(record.failed for record in records) or any(
            isinstance(defect, _INCOMPLETE_MULTIPART)
            for node, _ in recovered
            for defect in node.defects
        )

    def _recover_part(
        self,
        parts,
        serialization_parts,
        text,
        owner,
        parent,
        raw,
        listed=False,
    ):
        """Parse a part hidden in an epilogue and add it to the walk.

        The hidden part is evidence: a failure of the recovery is a
        defect of the part that owns the epilogue, never a silent loss.
        A part nested too deep for the stack ends the parse as any
        nesting that is too deep (``MailParserRecursionError``).  The
        part is built first and added only when the whole unit succeeded.

        Args:
            parts (list): the parts to walk, as (part, inside_attachment)
            serialization_parts (list): the parts the budget counts
            text (str): the text of the hidden part
            owner (int): index of the part whose epilogue holds it
            parent (int): index of the enclosing part in the tree
            raw (str): the evidence reported when the unit fails
            listed (bool): whether the sub-parts of the hidden part are
                entries of the tree too, read as any part is
        """
        with UnitGuard(
            "epilogue-recovery",
            self._record_parser_error,
            part=owner,
            raw=raw,
        ):
            p = email.message_from_string(
                text,
                _class=self._message_class(),
                policy=RECOVERING_POLICY,
            )
            nodes = list(_walk_with_parents(p))
            first = len(parts)
            entries = nodes if listed else nodes[:1]
            records = [
                _PartRecord(sub, parent if above is None else first + above)
                for sub, above in entries
            ]
            parts.extend((sub, True) for sub, _ in entries)
            self._tree_records.extend(records)
            serialization_parts.extend(sub for sub, _ in nodes)
            if listed:
                self._listed_subparts.add(first)

    def _recover_close_clashes(self, parts, clashes, serialization_parts):
        """Recover the sub-parts of an inner ``ancestor--`` multipart.

        RFC 2046 section 5.1.1: the close delimiter is the boundary
        followed by ``--``.  An inner boundary ``B--`` makes the first
        delimiter of the inner part the close of the enclosing ``B``,
        so the sub-parts of the inner part, delimited by ``--B--``
        lines and closed by ``--B----``, stay in the epilogue of that
        ancestor.  They are read once from there; what follows the
        inner close is the ancestor's own epilogue.  The close ended
        the ancestor inside its last clashing child, so that child
        owns the recovered part: reading the same epilogue for every
        clashing sibling would multiply the body and the attachments
        by their number.  The message is not changed and the defects
        stay.

        Args:
            parts (list): the parts to walk, as (part, inside_attachment)
            clashes (list): per part, the index of the enclosing part
                whose delimiter its boundary matches, or None
            serialization_parts (list): the parts the budget counts

        Returns:
            set: indices of the ancestors whose epilogue was read
        """
        read = set()
        chosen = []
        for i in range(len(clashes) - 1, -1, -1):
            clash = clashes[i]
            if clash is None or clash in read:
                continue
            inner = self._tree_records[i].view.get_boundary()
            outer = self._tree_records[clash].view.get_boundary()
            epilogue = parts[clash][0].epilogue
            if (
                inner is None
                or outer is None
                or epilogue is None
                or inner != outer + "--"
                or "\r" in inner
                or "\n" in inner
            ):
                continue
            read.add(clash)
            chosen.append((i, clash, inner, epilogue))
        for i, clash, inner, epilogue in reversed(chosen):
            close = re.compile(
                r"(?:\A|(?<=[\r\n]))--" + re.escape(inner) + r"--[ \t]*"
                r"(?:\r\n|\r|\n|\Z)"
            ).search(epilogue)
            hidden = epilogue if close is None else epilogue[: close.end()]
            text = (
                f"Content-Type: {self._container_type(parts[i][0], inner)}"
                f"\n\n--{inner}\n{hidden}"
            )
            self._recover_part(
                parts, serialization_parts, text, clash, i, hidden, True
            )
        return read

    @staticmethod
    def _container_type(part, boundary):
        """Return the Content-Type the rebuilt container is read with.

        The first Content-Type of the inner part as stored, so that the
        subtype and the parameters are the ones of the wire and the
        boundary is read as the part reads it.  It is copied only when
        every line break of it is followed by white space, so that no
        caller-built value can end the header or open a part.  Otherwise
        the boundary is quoted by hand, with the subtype ``mixed``.

        Args:
            part (email.message.Message): the inner part
            boundary (str): its boundary

        Returns:
            str: the value of the Content-Type header
        """
        declared = stored_text(_declared_content_type(part))
        if declared and not _BARE_BREAK.search(declared):
            return declared
        quoted = boundary.replace("\\", "\\\\").replace('"', '\\"')
        return f'multipart/mixed; boundary="{quoted}"'

    def _enter_enclosing(self, i, p, enclosing):
        """Open a container part in the walk of enclosing boundaries.

        Run outside the guard of the part: the stack must follow the
        tree whether the part parses or fails, or a later clash goes
        unreported.  The boundary is the one the email package splits
        on, not the text shown: the octets of a bytes message stay
        distinct.

        Args:
            i (int): position of the part in the MIME tree
            p (email.message.Message): the part
            enclosing (_EnclosingBoundaries): boundaries of the open parts

        Returns:
            int: index of the enclosing part the delimiter of this one
            matches, None when it matches none or the part holds no
            sub-parts
        """
        record = self._tree_records[i]
        view = record.view
        boundary = None
        if view.get_content_maintype() == "multipart":
            boundary = view.get_boundary()
        if i >= self._structural_parts or (
            boundary is None and not p.is_multipart()
        ):
            return None
        return enclosing.enter(i, record.parent, boundary)

    def _parse_part(self, i, p, inside_attachment, budget, clash):
        """Read one MIME part: its headers, attachment and body text.

        Args:
            i (int): position of the part in the MIME tree
            p (email.message.Message): the part
            inside_attachment (bool): whether an attachment contains it
            budget (SerializationBudget): work left for containers
            clash (int): index of the enclosing part whose delimiter this
                part's boundary matches, None when it matches none
        """
        self._decode_part_headers(p, i)
        record = self._tree_records[i]
        view = record.view
        metadata, metadata_defects = mime_header_view(view)
        if (
            p is not view
            and not p.is_multipart()
            and view.get_content_maintype() in ("multipart", "message")
            and "content-type" in metadata
            and not any(
                isinstance(d, _INCOMPLETE_MULTIPART) for d in p.defects
            )
        ):
            # A caller's parser may have read a container as a leaf.
            # Keep its payload opaque. Existing boundary defects
            # already describe an incomplete multipart.
            metadata_defects.append(
                "content-type[0]: incomplete-container; "
                f"raw={metadata['content-type']!r}"
            )
        filename_diagnostics = []
        filename = decode_header_part(
            mime_filename(metadata, defects=metadata_defects),
            defects=filename_diagnostics,
        )
        metadata_defects.extend(d.detail for d in filename_diagnostics)
        charset = mime_charset(metadata, "utf-8", defects=metadata_defects)
        charset_raw = mime_charset(metadata)
        boundary = None
        if view.get_content_maintype() == "multipart":
            boundary = mime_boundary(
                metadata, defects=metadata_defects, container=p.is_multipart()
            )
        if clash is not None:
            metadata_defects.append(
                "invalid-boundary-parameter: matches the "
                f"delimiter of part {clash}; raw={boundary!r}"
            )
        if i >= self._structural_parts and i not in self._listed_subparts:
            # The sub-parts of a part rebuilt from the epilogue
            # are no entries of the tree: they are read as parts
            # are, and reported on that part.
            subs = islice(_walk_with_parents(p), 1, None)
            for number, (sub, _) in enumerate(subs, 1):
                sub_metadata, details = mime_header_view(sub)
                if sub.get_content_maintype() == "multipart":
                    mime_boundary(
                        sub_metadata,
                        defects=details,
                        container=sub.is_multipart(),
                    )
                metadata_defects.extend(
                    f"sub-part {number}: {detail}" for detail in details
                )
        container = p.is_multipart()
        encoding = view.transfer_encoding()
        # RFC 2045 section 6.4: an unknown mechanism is opaque.
        opaque = (
            not encoding.error and encoding.mechanism not in _KNOWN_ENCODINGS
        )
        content_id = ported_string(metadata.get("content-id"))
        # A Content-ID may name an attached container, but does not
        # by itself turn the container into an attachment.
        if container or metadata.get_content_subtype() not in (
            "html",
            "plain",
        ):
            fallback_id = content_id
        else:
            fallback_id = ""
        is_file, is_body = _part_roles(
            metadata,
            named=bool(filename or (not container and fallback_id)),
            container=container,
            inside_attachment=inside_attachment,
            opaque=opaque,
        )
        if is_file and not filename and fallback_id:
            try:
                _safe_attachment_filename(fallback_id)
            except ValueError:
                metadata_defects.append(
                    f"unusable-content-id-filename: raw={fallback_id!r}"
                )
                fallback_id = ""
        if metadata_defects:
            self._has_defects = True
            self._record_part_category(i, "MimeHeaderDefect")
            self._defects.append(
                {
                    "mime-headers": [
                        f"MimeHeaderDefect: part {i}, {detail}"
                        for detail in metadata_defects
                    ]
                }
            )
        if is_file or is_body:
            octets = None
            if is_file:
                needs_name = not filename
                if needs_name:
                    filename = fallback_id or _fallback_filename(
                        i, metadata, opaque, container
                    )
                record.roles += ("attachment",)
                log.debug(f"Email part {i!r} is an attachment")
                log.debug(f"Filename {filename!r} part {i!r}")
                binary = False
                mail_content_type = ported_string(metadata.get_content_type())
                log.debug(
                    f"Mail content type {mail_content_type!r} part {i!r}"
                )
                transfer_encoding = encoding.mechanism
                log.debug(
                    f"Transfer encoding {transfer_encoding!r} part {i!r}"
                )
                content_disposition = ported_string(
                    metadata.get("content-disposition")
                )
                log.debug(
                    f"content-disposition {content_disposition!r} part {i!r}"
                )

                if container:
                    transfer_encoding = _declared_encoding(metadata)
                    try:
                        payload = _container_payload(p, view, budget)
                    except (SerializationLimitError, RecursionError):
                        self._record_container_limit(i, filename)
                        return
                    binary = False
                    log.debug(f"Filename {filename!r} part {i!r} is multipart")
                elif transfer_encoding == "base64":
                    # A charset describes the decoded content, never
                    # the Base64 alphabet (RFC 2045 section 6.4).
                    payload = view._ascii_payload()
                    binary = True
                    log.debug(f"Filename {filename!r} part {i!r} is binary")
                else:
                    # Every other encoding — uuencode, quoted-printable,
                    # 7bit, 8bit, binary — is re-encoded to base64 from
                    # the decoded bytes.  An attachment is a file, not
                    # text: reading it back through a charset dropped
                    # every byte that charset cannot represent (half of a
                    # binary payload), so the extracted file was neither
                    # the attachment nor the bytes on the wire, and its
                    # hash never matched what the recipient received.
                    self._check_wire_surrogates(view, mail_content_type, i)
                    octets = view.get_payload(decode=True)
                    record.size = len(octets)
                    payload = base64.b64encode(octets).decode("ascii")
                    binary = True
                    log.debug(
                        f"Filename {filename!r} part {i!r} is binary"
                        f" ({transfer_encoding!r} re-encoded to base64)"
                    )
                    transfer_encoding = "base64"

                payload, encodable = self._utf8_payload(
                    payload, mail_content_type, i, binary=binary
                )
                if encodable and not binary:
                    binary = True
                    transfer_encoding = "base64"

                record.attachment = len(self._attachments)
                self._attachments.append(
                    _attachment_entry(
                        filename,
                        payload,
                        binary=binary,
                        content_type=mail_content_type,
                        content_id=content_id,
                        disposition=content_disposition,
                        charset=charset_raw,
                        transfer_encoding=transfer_encoding,
                    )
                )
                if needs_name:
                    self._fallback_attachments.append(self._attachments[-1])

            if is_body:
                log.debug(f"Decoding body text for email part {i!r}")
                media_type = view.get_content_type()
                if not is_file:
                    self._check_wire_surrogates(view, media_type, i)
                if octets is None:
                    octets = view.get_payload(decode=True)
                record.size = len(octets or b"")
                payload = self._decode_body_payload(view, octets, charset, i)

                if payload:
                    record.roles += ("body",)
                    subtype = view.get_content_subtype()
                    if subtype == "html":
                        self._text_html.append(payload)
                    elif subtype == "plain":
                        self._text_plain.append(payload)
                    else:
                        if media_type.startswith("multipart/"):
                            log.warning("Incomplete multipart at part %d", i)
                        self._text_not_managed.append(payload)

            if not container and encoding.mechanism in _UU_ENCODINGS:
                self._recover_uuencode(view, i, record.attachment)

    @_unexpected_errors_guarded
    def get_server_ipaddress(self, trust):
        """
        Return the ip address of sender

        Overview:
        Extract a reliable sender IP address heuristically for each message.
        Although the message format dictates a chain of relaying IP
        addresses in each message, a malicious relay can easily alter that.
        Therefore we cannot simply take the first IP in
        the chain. Instead, our method is as follows.
        First we trust the sender IP reported by our mail server in the
        Received headers, and if the previous relay IP address is on our trust
        list (e.g. other well-known mail services), we continue to
        follow the previous Received line, till we reach the first unrecognized
        IP address in the email header.

        From article Characterizing Botnets from Email Spam Records:
            Li Zhuang, J. D. Tygar

        In our case we trust only our mail server with the trust string.

        The walk continues only while a trusted hop names a *private* IP,
        which marks an internal relay.  A trusted hop naming no IP at all
        ends the search with ``None``: extraction failing there used to
        drop the loop into older Received headers, which the sender wrote,
        so every trick that defeats extraction on the genuine hop returned
        an attacker-chosen IP instead of nothing (CWE-345).

        Args:
            trust (string): String that identify our mail server

        Returns:
            string with the ip address, or None when no trusted hop names
            a public sender IP
        """
        log.debug(f"Trust string is {trust!r}")

        if not trust.strip():
            return

        if not self.message:
            return

        for i in self._header_index.get("received", []):
            if trust not in ported_string(i):
                continue

            log.debug(f"Trust string {trust!r} is in {i!r}")
            # The text as stored, which the parse reads too: NFC joins
            # "=" or ">" with a combining mark into another character,
            # and the clause would be split in two ways.
            candidates = self._sender_ip_candidates(i)
            if not candidates:
                # Nothing to read on an authoritative hop: stop, never fall
                # through to a header the sender controls.
                log.debug("Trusted hop names no sender IP, stopping")
                return None

            try:
                ip = ipaddress.ip_address(candidates[-1])
            except ValueError:
                # No address either ("01.2.3.4"): only a private one
                # marks an internal relay.
                log.debug("Trusted hop names no valid sender IP, stopping")
                return None
            if not ip.is_private:
                log.debug(f"Found sender IP {candidates[-1]!r}")
                return candidates[-1]
            # Private IP: an internal relay, keep following the chain.

    def _sender_ip_candidates(self, received_header):
        """
        Return the IP addresses named in the ``from`` clause of a header.

        Args:
            received_header (string): The received header string

        Returns:
            list of IP address strings, in the order they appear; empty
            when the clause names none or names one ambiguously, see
            ``utils.sender_ip_candidates()``
        """
        return sender_ip_candidates(received_header).addresses

    def _public_ip(self, check):
        """
        Return the last candidate address, if it parses and is public.

        Args:
            check (list): IP address strings from a ``from`` clause

        Returns:
            string with the ip address or None
        """
        if check:
            try:
                ip_str = str(check[-1])
                log.debug(f"Found sender IP {ip_str!r}")
                ip = ipaddress.ip_address(ip_str)
            except ValueError:
                return None
            else:
                if not ip.is_private:
                    log.debug(f"IP {ip_str!r} not private")
                    return ip_str
        return None

    def _extract_ip(self, received_header):
        """
        Extract the sender IP from a received header if it is not private.
        Supports both IPv4 (RFC 791) and IPv6 (RFC 5952) addresses.

        Args:
            received_header (string): The received header string

        Returns:
            string with the ip address or None
        """
        return self._public_ip(self._sender_ip_candidates(received_header))

    def _attachments_for_disk(self):
        """Offer declared names first without reordering public views."""
        if not self._fallback_attachments:
            yield from self.attachments
            return
        # Compare by identity. The two files may have equal metadata
        # and payloads, and callers can reorder the public list.
        fallbacks = {id(item) for item in self._fallback_attachments}
        for fallback in (False, True):
            for item in self.attachments:
                if (id(item) in fallbacks) == fallback:
                    yield item

    def write_attachments(self, base_path):
        """Save files in one batch, giving declared names priority.

        Args:
            base_path: destination directory.

        Raises:
            MailParserPathError: if a file escapes the destination.
        """
        write_attachments(self._attachments_for_disk(), base_path)

    def __getattr__(self, name):
        """
        Expose any header dynamically as ``X``, ``X_json`` or ``X_raw``.

        Underscores in ``name`` stand for dashes, so ``mail.X_MSMail_Priority``
        reads the ``X-MSMail-Priority`` header.  Only reached for names the
        *caller* asks for, so ``X_json`` may resolve through ``getattr`` and
        reach the computed parts — ``attachments_json`` and friends.  Names
        taken from a parsed message must never come through here;
        ``_header_value()`` serves those, and its docstring explains why.

        Raises:
            AttributeError: for private names.  Without this, an unset
                internal attribute is answered as an absent header and a
                bug inside a property is silently reported as "".
        """
        if name.startswith("_"):
            raise AttributeError(
                f"{type(self).__name__!r} object has no attribute {name!r}"
            )

        return self._dynamic_value(name.rstrip("_").lower())

    @_unexpected_errors_guarded
    def _dynamic_value(self, name):
        """Resolve a name the caller typed, as ``X``, ``X_json`` or ``X_raw``.

        Args:
            name (str): attribute name asked for, lowercased

        Returns:
            the header value, its JSON, or its raw JSON
        """
        if name.endswith("_json"):
            return json.dumps(getattr(self, name[:-5]), ensure_ascii=False)

        if name.endswith("_raw"):
            raw = self._stored_headers.get(name[:-4].replace("_", "-"), [])
            # Keep folds, encoded words and the original normalization.
            return json.dumps(
                [literal_text(i) for i in raw], ensure_ascii=False
            )

        return self._header_value(name.replace("_", "-"))

    @property
    @_unexpected_errors_guarded
    def attachments(self):
        """
        Return a list of all attachments in the mail.

        The ``filename`` value is decoded from untrusted email metadata and
        must not be used directly to construct filesystem paths. Use
        ``write_attachments()`` when saving attachments. ``safe_filename``
        contains a sanitized basename, or ``None`` if no usable basename
        exists.
        """
        return self._attachments

    @property
    @_unexpected_errors_guarded
    def received(self):
        """
        Return a list of all received headers parsed
        """
        return self._received

    @property
    @_unexpected_errors_guarded
    def received_json(self):
        """
        Return a JSON of all received headers
        """
        return json.dumps(self.received, ensure_ascii=False, indent=2)

    @property
    @_unexpected_errors_guarded
    def received_raw(self):
        """
        Return a list of all received headers in raw format
        """
        output = []
        for i in self._header_index.get("received", []):
            output.append(decode_header_part(i))
        return output

    @property
    @_unexpected_errors_guarded
    def mime_tree(self):
        """
        Return the MIME tree: one entry per MIME part, in wire order.

        Entry ``i`` describes part ``i``, the number defect messages quote
        as ``part N``, and names its enclosing part in ``parent``.  Values
        are the ones the message declares; they are untrusted text.

        Returns:
            list of dict, empty when no message was parsed
        """
        if self._mime_tree is None:
            self._mime_tree = self._build_mime_tree()
        return self._mime_tree

    @property
    @_unexpected_errors_guarded
    def mime_tree_json(self):
        """
        Return the MIME tree as JSON
        """
        return json.dumps(self.mime_tree, ensure_ascii=False, indent=2)

    @property
    @_unexpected_errors_guarded
    def body(self):
        """
        Return all text plain and text html parts of mail delimited from string
        "--- mail_boundary ---"
        """
        return "\n--- mail_boundary ---\n".join(
            self.text_plain + self.text_html + self.text_not_managed
        )

    @property
    @_unexpected_errors_guarded
    def headers(self) -> dict:
        """
        Return only the headers as Python object.

        Values resolve through ``_header_value()``, never ``getattr``: the
        keys come straight from the sender, so attribute lookup on them
        returns bound methods (``Parse:``) or re-enters this very property
        (``Headers_json:``).  Excluding single names from the key set is
        not a fix — it is what let ``Headers_json`` through after
        ``Headers`` was excluded.
        """
        # Dedupe case-insensitively, keeping the first spelling seen as the
        # key.  Header names are compared case-insensitively, so _header_value
        # returns every occurrence for each of them: deduping on the exact
        # spelling instead would emit one full value list per casing, and a
        # sender repeating one 20-char name in n casings would get an n x n
        # blowup (CWE-407) — 271 KB of headers cost 7.6 s and 540 MB of JSON.
        names = {}
        for i in self.message.keys() if self.message else []:
            names.setdefault(i.lower(), i)
        return {i: self._header_value(i) for i in names.values()}

    @property
    @_unexpected_errors_guarded
    def headers_json(self):
        """
        Return the JSON of headers
        """
        return json.dumps(self.headers, ensure_ascii=False, indent=2)

    @property
    @_unexpected_errors_guarded
    def text_plain(self):
        """
        Return a list of all text plain parts of email.
        """
        return self._text_plain

    @property
    @_unexpected_errors_guarded
    def text_html(self):
        """
        Return a list of all text html parts of email.
        """
        return self._text_html

    @property
    @_unexpected_errors_guarded
    def text_not_managed(self):
        """
        Return a list of all text not managed of email.
        """
        return self._text_not_managed

    @property
    def date(self):
        """
        Return the mail date in datetime.datetime format and UTC.
        """
        return self._date_result.value

    @property
    def timezone(self):
        """
        Return timezone. Offset from UTC.
        """
        return self._date_result.timezone

    @property
    def date_json(self):
        """
        Return the JSON of date
        """
        if self.date:
            return json.dumps(self.date.isoformat(), ensure_ascii=False)

    @property
    @_unexpected_errors_guarded
    def mail(self):
        """
        Return the Python object of mail parsed
        """
        return self._mail

    @property
    @_unexpected_errors_guarded
    def mail_json(self):
        """
        Return the JSON of mail parsed
        """
        if self.mail.get("date") and self.date:
            self._mail["date"] = self.date.isoformat()
        return json.dumps(self.mail, ensure_ascii=False, indent=2)

    @property
    @_unexpected_errors_guarded
    def mail_partial(self):
        """
        Return the Python object of mail parsed
        with only the mains headers
        """
        return self._mail_partial

    @property
    @_unexpected_errors_guarded
    def mail_partial_json(self):
        """
        Return the JSON of mail parsed partial
        """
        if self.mail_partial.get("date") and self.date:
            self._mail_partial["date"] = self.date.isoformat()
        return json.dumps(self.mail_partial, ensure_ascii=False, indent=2)

    @property
    def address_header_defects(self):
        """Recovery/ambiguity evidence, with header, occurrence and raw item.

        ``recovered`` indicates a structurally determined mailbox. Otherwise
        candidates are evidence only and are omitted from address tuples.
        Occurrences are zero-based; duplicate header values remain in *_raw.
        """
        return self._address_header_defects

    @property
    def received_header_defects(self):
        """Return raw ambiguous trace fields and their wire occurrences.

        Unbalanced lexical syntax is retained as evidence and excluded
        from sender attribution. Occurrence indices are zero-based.
        """
        return self._received_header_defects

    @property
    def date_header_defects(self):
        """Return date recovery evidence for all date-bearing occurrences.

        Reasons distinguish invalid syntax/components from a mismatched
        weekday whose numerical calendar date could be recovered safely.
        Raw evidence retains the complete original field, including the
        trace clauses for Received dates.
        """
        return self._date_header_defects

    @property
    def return_path_header_defects(self):
        """Return multiplicity and missing-delimiter diagnostics.

        These are observations, not authentication results. Values and
        their occurrence order remain available in ``return_path_raw``.
        """
        return self._return_path_header_defects

    @property
    def header_decoding_defects(self):
        """Return decoding evidence with part and occurrence context."""
        return self._header_decoding_defects

    @property
    def payload_encoding_defects(self):
        """Return uuencode recovery counts and residual text by part."""
        return self._payload_encoding_defects

    @property
    def resource_limit_defects(self):
        """Return omitted container representations and their MIME indices."""
        return self._resource_limit_defects

    @property
    def parser_error_defects(self):
        """Return the units that failed unexpectedly, with their raw text.

        A header occurrence, a Received hop or a MIME part that raised an
        exception the parser did not expect is absent from the parsed
        values; its neighbours are intact.  Each entry names the ``unit``,
        the ``header``, ``occurrence`` and ``part`` that apply (otherwise
        None), the bounded ``raw`` text with ``truncated``, the class of
        the ``exception`` and a bounded ``detail``.  ``recovered`` is
        always False.
        """
        return self._parser_error_defects

    @property
    def defects(self):
        """
        The defects property contains a list of
        all the problems found when parsing this message.
        """
        return self._defects

    @property
    def defects_categories(self):
        """
        Return a set with only defects categories.
        """
        return self._defects_categories

    @property
    def has_defects(self):
        """
        Return a boolean: True if mail has defects.
        """
        return self._has_defects

    @property
    def message(self):
        """
        email.message.Message class.
        """
        return self._message

    @property
    @_unexpected_errors_guarded
    @_forgets_parameters
    def message_as_string(self):
        """
        Return the entire message flattened as a string.

        The generator of the ``email`` package recurses once per MIME
        nesting level, and it runs out of stack well before the parser
        does: a message can parse cleanly and still be too deep to
        flatten.  The original tree stays readable through ``message``
        and ``mime_tree``.

        Raises:
            MailParserRecursionError: if the message is nested too
                deeply to flatten.
        """
        if not self.message:
            return ""
        try:
            return as_string_safe(self.message)
        except RecursionError as exc:
            raise MailParserRecursionError(
                "Message nesting too deep to flatten"
            ) from exc

    @property
    def to_domains(self):
        """
        Return all domain of 'to' and 'reply-to' email addresses
        """
        return get_to_domains(self.to, self.reply_to)
