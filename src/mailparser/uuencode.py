"""Recover additional uuencoded files from a single MIME leaf."""

from __future__ import annotations

import binascii
import re
from dataclasses import dataclass, field

# Match the feed parser's line breaks. Keep offsets into the original
# text so malformed blocks and intervening text retain their endings.
_LINE = re.compile(r"([^\r\n]*)(?:\r\n?|\n|\Z)")
_NONBLANK = re.compile(r"[^ \t\r\n]")
_DATA = re.compile(r"[ -`]{1,61}")
_FILE_LIMIT = 256
_BYTE_LIMIT = 8 * 1024**2
_RESIDUAL_LIMIT = 4096


def _begin(line):
    """Locate the filename separator required by older Python readers."""
    if not line.startswith("begin "):
        return None
    end = line.find(" ", 6)
    if end <= 6 or not line[6:end].isascii():
        return None
    try:
        int(line[6:end], 8)
    except ValueError:
        return None
    return end + 1


def _decode_line(line):
    """Reject short lines that a2b_uu would silently pad with zeros."""
    if not _DATA.fullmatch(line):
        return None
    encoded = line.replace("`", " ").encode("ascii")
    count = encoded[0] - 32
    if not 1 <= count <= 45 or len(encoded) != 1 + 4 * ((count + 2) // 3):
        return None
    try:
        decoded = binascii.a2b_uu(encoded)
    except binascii.Error:
        return None
    if binascii.b2a_uu(decoded)[:-1] != encoded:
        return None
    return decoded


@dataclass
class _Result:
    """One bounded diagnostic and the files recovered from this part."""

    detail: str
    blocks_found: int
    files: list[tuple[str, bytes]] = field(default_factory=list)
    excerpts: list[str] = field(default_factory=list)
    remaining: int = _RESIDUAL_LIMIT
    truncated: bool = False
    limited: bool = False

    def keep(self, text, start, end):
        """Keep a bounded excerpt from a disjoint range of source text."""
        length = min(end - start, self.remaining)
        if length:
            self.excerpts.append(text[start : start + length])
            self.remaining -= length
        self.truncated |= length < end - start


class UuencodeRecovery:
    """Share additional file and decoded byte limits across one parse."""

    def __init__(self):
        self._files_left = _FILE_LIMIT
        self._bytes_left = _BYTE_LIMIT

    def scan(self, text: str) -> _Result | None:
        """Check the stored leaf text, returning defects or None.

        The email package owns the first block. Its decoded value
        remains the primary body or attachment. Only a separate block
        after its closing line can produce another attachment.
        """
        lines = _LINE.finditer(text)
        prefix = False
        for first in lines:
            if _begin(first[1]) is not None:
                break
            if first[1].strip(" \t"):
                prefix = True
        else:
            result = _Result("missing uuencode begin", 0)
            result.keep(text, 0, len(text))
            return result

        for closing in lines:
            if closing[1].strip(" \t\f") == "end":
                break
            if _begin(closing[1]) is not None:
                count = 2 + sum(_begin(m[1]) is not None for m in lines)
                result = _Result("ambiguous uuencode block boundaries", count)
                result.keep(text, 0, len(text))
                return result
        else:
            result = _Result("missing uuencode end", 1)
            result.keep(text, 0, len(text))
            return result

        issues = []
        if prefix:
            issues.append("non-blank data before uuencode begin")
        if _NONBLANK.search(text, closing.end()):
            issues.append("non-blank data after uuencode end")
        if not issues:
            return None

        result = _Result(", ".join(issues), 1)
        if prefix:
            result.keep(text, 0, first.start())
        self._additional(text, lines, closing.end(), result)
        return result

    def _additional(self, text, lines, residual_start, result):
        """Decode disjoint blocks and leave rejected spans as evidence."""
        candidate = None
        data = bytearray()
        terminated = False
        for match in lines:
            line = match[1]
            name_start = _begin(line)
            if name_start is not None:
                result.blocks_found += 1
                candidate = None
                if not self._files_left:
                    result.limited = True
                    continue
                name = line[name_start:]
                if name.strip() and line[6 : name_start - 1].isdigit():
                    candidate = match.start(), name
                    data.clear()
                    terminated = False
                continue
            if candidate is None:
                continue
            if terminated:
                if line.strip(" \t\f") == "end":
                    start, name = candidate
                    result.keep(text, residual_start, start)
                    residual_start = match.end()
                    result.files.append((name, bytes(data)))
                    self._files_left -= 1
                    self._bytes_left -= len(data)
                candidate = None
                continue
            if line in (" ", "`"):
                terminated = True
                continue
            decoded = _decode_line(line)
            if decoded is None:
                candidate = None
            elif len(data) + len(decoded) > self._bytes_left:
                result.limited = True
                candidate = None
            else:
                data.extend(decoded)
        result.keep(text, residual_start, len(text))
