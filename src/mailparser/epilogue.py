"""Identify and read potential MIME continuations in an epilogue."""

import re
from email.feedparser import FeedParser

_LINE = re.compile(r"[^\r\n]*(?:\r\n|[\r\n]|\Z)")
_FIELD = re.compile(r"[!-9;-~]+:")
_TRANSPORT_PADDING = re.compile(r"[ \t]*(?:\r\n|[\r\n]|\Z)")
_MIME_FIELDS = (
    "content-type:",
    "content-disposition:",
    "content-transfer-encoding:",
    "content-id:",
    "content-description:",
)
_MAX_FIELD_LENGTH = max(map(len, _MIME_FIELDS))


def _body_start(text, start, end):
    """Find the separator after a header block with an explicit MIME field."""
    seen_field = False
    mime_field = False
    for line in _LINE.finditer(text, start, end):
        left, right = line.span()
        if left == right or text[left] in "\r\n":
            return right if mime_field and left < right else None
        if text[left] in " \t" and seen_field:
            continue
        field = _FIELD.match(text, left, right)
        if field is None:
            return None
        seen_field = True
        stop = field.end()
        if stop - left <= _MAX_FIELD_LENGTH:
            mime_field |= text[left:stop].lower() in _MIME_FIELDS
    return None


def _delimiter_lines(text, boundary):
    """Yield the whole lines that match an opening or closing delimiter."""
    prefix = "--" + boundary
    for line in _LINE.finditer(text):
        left, right = line.span()
        if not text.startswith(prefix, left, right):
            continue
        suffix = left + len(prefix)
        closing = text.startswith("--", suffix, right)
        padding = suffix + 2 if closing else suffix
        if _TRANSPORT_PADDING.fullmatch(text, padding, right):
            yield left, right, closing


def epilogue_spans(text, boundary):
    """Yield disjoint candidate spans from the first MIME continuation.

    Args:
        text (str): the original top-level epilogue
        boundary (str): the delimiter value used by the MIME parser

    Yields:
        tuple: start and end of an entity, or an end of None for an
        incomplete or ambiguous entity. A candidate with recognizable
        MIME headers has a start; an ambiguous one has two None values.
    """
    if not boundary or "\r" in boundary or "\n" in boundary:
        return
    start = None
    recognized = False
    for end, next_start, closing in _delimiter_lines(text, boundary):
        if start is not None:
            body = _body_start(text, start, end)
            if body is None:
                if recognized:
                    yield None, None
            else:
                recognized = True
                # The break before the delimiter belongs to the framing.
                # Keep the header separator when the entity has no body.
                line_end = 2 if text.endswith("\r\n", body, end) else 1
                yield start, max(body, end - line_end)
        if closing:
            if recognized:
                return
            start = None
        else:
            start = next_start
    if start is not None:
        credible = _body_start(text, start, len(text)) is not None
        if credible or recognized:
            yield (start if credible else None), None


class EpilogueLimitError(Exception):
    """An optional epilogue parse reached a MIME work limit."""


def _content_type_cost(part):
    """Estimate one read of the parent's first Content-Type."""
    cost = 0
    for name, value in part.raw_items():
        cost += len(name) + 1
        if name.lower() == "content-type":
            return cost + len(value)
    return cost


class EpilogueFeedParser(FeedParser):
    """Build candidate nodes within a shared count and a depth limit.

    Args:
        factory: class used to build the original message
        policy: the original parser policy
        remaining (int): how many new MIME nodes may be built
        characters (int): work left for repeated parent header reads
        default_type (str): the recovered entity's default media type
    """

    def __init__(self, factory, policy, remaining, characters, default_type):
        super().__init__(_factory=factory, policy=policy)
        self.remaining = remaining
        self.remaining_characters = characters
        self._default_type = default_type
        self._parent_header_costs = {}

    def _new_message(self):
        # FeedParser's stack is updated by this hook before it reads
        # nested content and adds another boundary check for each line.
        depth = len(self._msgstack)  # pyright: ignore[reportAttributeAccessIssue]
        if not self.remaining or depth >= 32:
            raise EpilogueLimitError
        parent = self._cur  # pyright: ignore[reportAttributeAccessIssue]
        if parent is not None:
            # FeedParser re-reads this header to choose the child's default.
            if parent not in self._parent_header_costs:
                self._parent_header_costs[parent] = _content_type_cost(parent)
            self.remaining_characters -= self._parent_header_costs[parent]
            if self.remaining_characters < 0:
                raise EpilogueLimitError
        super()._new_message()  # pyright: ignore[reportAttributeAccessIssue]
        self.remaining -= 1
        if depth == 0:
            current = self._cur  # pyright: ignore[reportAttributeAccessIssue]
            current.set_default_type(self._default_type)
