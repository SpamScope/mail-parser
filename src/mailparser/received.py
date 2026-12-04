"""Bounded lexical scanning of Received trace fields (RFC 5321/5322)."""

import re

from mailparser.const import _SENDGRID_DATE_RE
from mailparser.exceptions import MailParserReceivedParsingError

_KEYWORD = re.compile(
    r"(from|by|via|with|id|for|envelope-from|envelope-sender)"
    r"(?=[ \t\r\n])",
    # ASCII: without it "wıth" (U+0131) is a keyword, for a str only.
    re.I | re.A,
)
_FWS = " \t\r\n"
# Words a server writes before the name the client gave: qmail and
# CommuniGate write HELO, Yahoo EHLO, whichever command the client sent.
_HELO_MARKERS = ("helo", "ehlo", "ehelo")
_ENVELOPE_MARKERS = {
    name: re.compile(re.escape(name) + r"\s+<", re.I | re.ASCII)
    for name in ("envelope-from", "envelope-sender")
}


def _envelope_path_end(value, start):
    """Find a path's lexical end, visiting each character at most once."""
    quote = False
    literal = False
    comment = 0
    escaped = False
    nested = False
    depth = 1
    for index in range(start, len(value)):
        char = value[index]
        if escaped:
            escaped = False
        elif comment:
            if char == "\\":
                escaped = True
            elif char == "(":
                comment += 1
            elif char == ")":
                comment -= 1
        elif quote or literal:
            if char == "\\":
                escaped = True
            elif quote and char == '"':
                quote = False
            elif literal and char == "]":
                literal = False
        elif char == '"':
            quote = True
        elif char == "[":
            literal = True
        elif char == "(":
            comment = 1
        elif char == "<":
            nested = True
            depth += 1
        elif char == ">":
            depth -= 1
            if not depth:
                reason = "nested-envelope-address" if nested else None
                return index, reason
    return len(value), "unclosed-envelope-address"


def extract_envelope_address(value, *, marker=None, defects=None):
    """Recover the first complete envelope path with bounded scanning.

    Args:
        value (str): an envelope clause or a containing MTA annotation.
        marker (str): optional envelope-from/envelope-sender prefix.
        defects (list): optional destination for recovery diagnostics.

    Returns:
        str or None: the path contents, preserving quotes and obsolete
        routes. Empty SMTP paths keep the historical absent-value result.

    This locates lexical paths, not a full SMTP mailbox validator. Quoted
    delimiters, comments and domain literals remain literal evidence.
    Nested or unclosed paths cannot select a partial address. A closed bad
    path can be skipped to recover a later independent annotation. Searches
    resume after the consumed path, never at each nested opening bracket.
    At most one diagnostic per reason is emitted for this clause.
    """
    position = 0
    address = None
    reasons = set()
    while position < len(value):
        if marker is None:
            start = value.find("<", position)
            if start < 0:
                break
        else:
            match = _ENVELOPE_MARKERS[marker].search(value, position)
            if match is None:
                break
            start = match.end() - 1
        end, reason = _envelope_path_end(value, start + 1)
        if reason:
            reasons.add(reason)
        elif end > start + 1:
            address = value[start + 1 : end]
            break
        position = end + 1
    if defects is not None:
        defects.extend(
            {"reason": reason, "recovered": address is not None}
            for reason in sorted(reasons)
        )
    return address


def helo_argument_spans(value, groups, arguments=None):
    """Return sender-controlled HELO tails within ordered comment spans.

    Args:
        value (str): the from clause, excluding its keyword.
        groups (list): structural spans from the trace scanner.
        arguments (list): optional destination for the (start, end) of
            the HELO argument of each exclusion, in the same order: the
            one token after the marker, empty when a comment follows it.

    Returns:
        list: ordered (start, end) exclusions, at most one per comment.

    A comment's first token can be a hostname literally named ``helo``
    followed by an MTA address group. Preserve that layout, while an
    equals sign explicitly marks an argument even when it is a literal.
    The same holds for the first token of a nested comment: a comment
    the sender left open before the one the server writes makes that
    one a nested comment, and a reverse name ``helo`` would turn the
    address of the server into a HELO argument.
    Neither a top-level hostname nor a domain literal introduces a marker.
    The argument may be empty: qmail writes ``(HELO )`` for a client
    that gave no name.

    A marker that opens its comment excludes from itself to the end of
    the comment. A later marker, one that opens a nested comment
    included, excludes from the end of the comment's first token. RFC
    5321 section 4.4 puts nothing of the client inside the comment, so
    the vendor layouts decide, and in the ones that record a HELO name
    there only the first token is the server's.
    Exim writes the connection address there (``([ip]:port helo=x)``);
    CommuniGate writes the word ``account`` and then the account of the
    sender, which is no more the server's finding than the HELO name
    (``(account 8.8.8.8@evil.example HELO x)``).
    """
    spans = []
    for start, end in groups:
        if value[start - 1] != "(":
            continue
        initial = True
        opens = True
        escaped = False
        for index in range(start, end):
            char = value[index]
            if escaped:
                escaped = False
                initial = opens = False
                continue
            if char == "\\":
                escaped = True
                initial = opens = False
                continue
            if char == "(":
                # A nested comment opens no comment of the server: only
                # the first token of the top-level one is its own.
                opens = True
                continue
            if char in _FWS:
                continue
            first_token = initial
            opens_comment = opens
            initial = opens = False
            if index > start and value[index - 1] not in _FWS + "(":
                continue
            width = 5 if value[index : index + 5].lower() == "ehelo" else 4
            if value[index : index + width].lower() not in _HELO_MARKERS:
                continue
            argument = index + width
            if argument >= end or value[argument] not in _FWS + "=":
                continue
            while argument < end and value[argument] in _FWS:
                argument += 1
            explicit = argument < end and value[argument] == "="
            if explicit:
                argument += 1
                while argument < end and value[argument] in _FWS:
                    argument += 1
            if (
                not explicit
                and opens_comment
                and argument < end
                and value[argument] in "(["
            ):
                continue
            if arguments is not None:
                arguments.append(_argument_token(value, argument, end))
            if not first_token:
                # Never past the marker: one glued inside the first token
                # ("rdns(helo=x).example") keeps its argument excluded.
                index = min(index, _first_token_end(value, start, end))
            spans.append((index, end))
            break
    return spans


def _argument_token(value, start, end):
    """Return the span of the one token a HELO marker introduces.

    Args:
        value (str): the from clause, excluding its keyword.
        start (int): offset that follows the marker and its white space.
        end (int): offset that follows the last character of the comment.

    Returns:
        tuple: (start, stop). A HELO argument is one word (RFC 5321
        section 4.1.1.1); a comment in its place is no argument, so the
        text a server writes after a marker the sender left open is
        never taken for one.
    """
    stop = start
    if start < end and value[start] != "(":
        while stop < end and value[stop] not in _FWS:
            stop += 1
    return start, stop


def _first_token_end(value, start, end):
    """Return the offset that follows the first token of a comment.

    Args:
        value (str): the from clause, excluding its keyword.
        start (int): offset of the first character of the comment.
        end (int): offset that follows the last character of the comment.

    Returns:
        int: the offset of the white space that ends the first token, or
        ``end`` when the comment holds a single token.
    """
    while start < end and value[start] in _FWS:
        start += 1
    while start < end and value[start] not in _FWS:
        start += 1
    return start


def _clause_value(value):
    """Collapse formatting whitespace without rewriting quoted strings."""
    output = []
    quoted = False
    escaped = False
    whitespace = False
    for char in value.strip(_FWS):
        if char in _FWS and not quoted:
            whitespace = True
            continue
        if whitespace:
            output.append(" ")
            whitespace = False
        output.append(char)
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
    return "".join(output)


def split_received(value, *, defects=None, groups=None):
    """Split top-level clauses and date while preserving nested evidence.

    Args:
        value (str): complete raw Received field body.
        defects (list): optional destination for recovery reasons.
        groups (list): optional destination for comment/literal spans.

    Returns:
        tuple: ordered (keyword, value) pairs and a date string or None.

    Raises:
        MailParserReceivedParsingError: unbalanced lexical delimiters make
            the interpretation ambiguous. The message is a stable reason.

    Comments nest; quoted pairs are meaningful inside comments, quoted
    strings and domain literals. Neither clauses nor the stamp separator
    can begin inside those constructs or an angle address. Scanning is
    iterative and linear, including adversarial depth and whitespace.
    """
    boundaries = []
    comment = 0
    quote = False
    literal = False
    angle = False
    escaped = False
    separators = []
    group_start = 0
    sendgrid = None
    content_end = len(value.rstrip(_FWS))
    for index, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if comment:
            if char == "\\":
                escaped = True
            elif char == "(":
                comment += 1
            elif char == ")":
                comment -= 1
                if not comment and groups is not None:
                    groups.append((group_start, index))
            continue
        if quote or literal:
            if char == "\\":
                escaped = True
            elif quote and char == '"':
                quote = False
            elif literal and char == "]":
                literal = False
                if groups is not None:
                    groups.append((group_start, index))
            continue
        if char == "(":
            comment = 1
            group_start = index + 1
        elif char == ")":
            raise MailParserReceivedParsingError("unexpected-comment-close")
        elif char == '"':
            quote = True
        elif char == "[":
            literal = True
            group_start = index + 1
        elif char == "<":
            if angle:
                raise MailParserReceivedParsingError("nested-angle-address")
            angle = True
        elif char == ">":
            angle = False
        elif not angle:
            if char == ";":
                separators.append(index)
            elif not separators and (
                index == 0 or value[index - 1] in _FWS + ")"
            ):
                match = _KEYWORD.match(value, index)
                if match:
                    keyword = match.group(1).lower()
                    end = match.end()
                    while end < len(value) and value[end] in _FWS:
                        end += 1
                    # Retain the established MTA TLS annotation exception.
                    if keyword != "with" or not value[
                        end : end + 6
                    ].lower().startswith("cipher"):
                        boundaries.append((index, match.end(), keyword))
                elif char.isdigit() and sendgrid is None:
                    # A date ends the header. One in the middle would
                    # cut the clauses after it off: sender text before
                    # the address the server found, in a HELO name.
                    sendgrid = _SENDGRID_DATE_RE.match(value, index)
                    if sendgrid and sendgrid.end() != content_end:
                        sendgrid = None

    if (comment or literal) and groups is not None:
        groups.append((group_start, len(value)))
    for unclosed, reason in (
        (comment, "unclosed-comment"),
        (quote, "unclosed-quoted-string"),
        (literal, "unclosed-domain-literal"),
        (angle, "unclosed-angle-address"),
    ):
        if unclosed:
            raise MailParserReceivedParsingError(reason)

    end = len(value)
    date = None
    extra_clause = None
    if separators:
        end = separators[0]
        date = value[end + 1 :].strip(_FWS)
        if len(separators) > 1:
            # A known MTA emits "id token; for <recipient>; date".
            # Recover only that shape, using already-scanned top-level
            # separators. Never use split(';') inside quoted recipients
            # or date comments, and retain the malformed raw evidence.
            middle = value[end + 1 : separators[1]].strip(_FWS)
            parts = middle.split(None, 1)
            if len(separators) != 2 or len(parts) != 2:
                raise MailParserReceivedParsingError(
                    "ambiguous-date-separators"
                )
            if (
                not boundaries
                or boundaries[-1][2] != "id"
                or parts[0].lower() != "for"
                or not parts[1].startswith("<")
                or not parts[1].endswith(">")
            ):
                raise MailParserReceivedParsingError(
                    "ambiguous-date-separators"
                )
            extra_clause = ("for", _clause_value(parts[1]))
            date = value[separators[1] + 1 :].strip(_FWS)
            if defects is not None:
                defects.append(
                    {
                        "reason": "misplaced-date-separator",
                        "recovered": True,
                    }
                )
    elif sendgrid is not None:
        end = sendgrid.start()
        date = sendgrid.group(1)
        boundaries = [item for item in boundaries if item[0] < end]

    clauses = []
    for position, (_, start, keyword) in enumerate(boundaries):
        stop = (
            boundaries[position + 1][0]
            if position + 1 < len(boundaries)
            else end
        )
        clauses.append((keyword, _clause_value(value[start:stop])))
    if extra_clause is not None:
        clauses.append(extra_clause)
    return clauses, date
