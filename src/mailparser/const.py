#!/usr/bin/env python

"""
Copyright 2018 Fedele Mantuano (https://twitter.com/fedelemantuano)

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

import re
import string

# Each component stops at a question mark, keeping token scans bounded.
_ENCODED_WORD_RE = re.compile(r"=\?([^?\s]+)\?([bBqQ])\?([^?\s]*)\?=")
# The same token with whitespace allowed in the encoded-text, which the
# standard library accepts. The payload stops at a question mark too, so
# a failed attempt never reads past the next one.
_SPACED_ENCODED_WORD_RE = re.compile(r"=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=")
_WHITESPACE_RE = re.compile(r"\s")
# RFC 2978 section 2.3: a charset name is 1 to 40 mime-charset-chars.
_CHARSET_NAME_RE = re.compile(r"[A-Za-z0-9!#$%&'+^_`{}~-]{1,40}")

# A character that RFC 2046 section 5.1.1 does not allow in a boundary:
# anything but DIGIT, ALPHA and ' ( ) + _ , - . / : = ? and space.
BOUNDARY_NOT_BCHARS_RE = re.compile(r"[^0-9A-Za-z'()+_,\-./:=? ]")
# RFC 2045 section 6.8 alphabet, with padding only at the end. A single
# class followed by one bounded run cannot backtrack.
_BASE64_PAYLOAD_RE = re.compile(r"[A-Za-z0-9+/]*={0,2}")

# IPv4 pattern - validates octet range (0-255) per RFC 791.  The digits
# are ASCII: ``\d`` also matches the digits of every other script, which
# are no address (RFC 5321 section 4.1.3 builds Snum from DIGIT).
REGXIP = re.compile(
    r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
)

# IPv6 pattern - matches standard and common compressed forms per RFC 5952
# Alternation order matters: Python's ``re`` takes the first alternative
# that matches, not the longest.  The "trailing ::" branch therefore has to
# come *after* every branch that continues past the ``::`` — with it listed
# early, ``2a00:1450:4864:20::32`` matched only as ``2a00:1450:4864:20::``,
# reporting a different, valid, routable address as the sender.
REGXIP6 = re.compile(
    r"(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"  # full form
    r"|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"  # 6 groups after ::
    r"|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"  # 1 group after ::
    r"|:(?::[0-9a-fA-F]{1,4}){1,7}"  # ::x:x...
    r"|(?:[0-9a-fA-F]{1,4}:){1,7}:"  # trailing ::
    r"|::)"  # just ::
)

# RFC 5321 §4.1.3 tags an IPv6 literal as ``[IPv6:2a00:...]``.  REGXIP6
# happily starts matching at the ``6`` of the tag and yields
# ``6:2a00:1450:4864:20::`` — a different, valid, routable address that an
# analyst would then act on.  Blank the tag before scanning.
# ASCII: without the flag "ıPv6:" (U+0131) is the tag too, for a str
# only, and the two entry points read one clause in two ways.
_IPV6_TAG_RE = re.compile(r"IPv6:", re.I | re.A)

# A name may hold the text of an address ("static.4.3.2.1.example", the
# reverse name many providers give): these characters around a match make
# it a part of a name, not an address. ASCII only, so that an octet reads
# the same whether it was decoded, escaped or replaced.
NAME_CHARS = string.ascii_letters + string.digits + "._-"

# The two patterns for a scan of a whole clause: a match starts only
# where no name character precedes it. The plain patterns try every
# offset of a run like "ffff:ffff:ffff:" (0.5 s per megabyte) to find
# matches inside names, which are no addresses.
# Keep a dotted tail with its IPv6 prefix (RFC 5321 §4.1.3).
# Validate octets after tokenization to distinguish invalid from absent.
IPV4_TOKEN_RE = re.compile(
    rf"(?<![{re.escape(NAME_CHARS)}])"
    r"(?:(?<!:)(?:[a-fA-F0-9]{0,4}:){2,7})?"
    r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
)
IPV6_TOKEN_RE = re.compile(
    rf"(?<![{re.escape(NAME_CHARS)}:])" + REGXIP6.pattern
)

# SendGrid non-standard date format (no semicolon). ASCII: the digits of
# another script are a date for a str only, not for the same octets.
_SENDGRID_DATE_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{9}\s+\+0000\s+UTC)"
    r"\s+m=\+\d+\.\d+",
    re.I | re.A,
)

EPILOGUE_DEFECTS = {"StartBoundaryNotFoundDefect"}

ADDRESSES_HEADERS = set(
    ["bcc", "cc", "delivered-to", "from", "reply-to", "to"]
)

# These parts are always returned
OTHERS_PARTS = set(
    [
        "attachments",
        "body",
        "date",
        "message-id",
        "received",
        "subject",
        "timezone",
        "to_domains",
        "user-agent",
        "x-mailer",
        "x-original-to",
    ]
)

# Subset of OTHERS_PARTS that MailParser computes itself: each maps to a
# property, not to a header read off the wire.  ``_make_mail()`` resolves
# only these names through attribute access; every other key it handles is
# a header name chosen by the sender and goes through
# ``MailParser._header_value()``, which never touches an attribute.  Keep
# this set in sync with OTHERS_PARTS and with the properties in core.py.
#
# These names shadow a header of the same name in ``mail`` / ``mail_json``:
# a message carrying a literal ``Body:`` header reports the computed body
# there, not the header value.  The wire value is never lost — it is in
# ``headers`` / ``headers_json`` under its own name — but a consumer
# reading only ``mail_json`` will not see it.
COMPUTED_PARTS = set(
    [
        "attachments",
        "body",
        "date",
        "received",
        "timezone",
        "to_domains",
    ]
)
