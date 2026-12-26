# AGENTS.md

This file is the shared source of repository instructions for Codex, Claude Code,
and other coding agents. It applies throughout this repository. Keep shared
instructions here; `CLAUDE.md` imports this file for Claude Code.

## Engineering Principles

- **DRY** — extract repeated logic; no copy-paste code.
- **KISS** — simplest solution that works; no clever tricks.
- **YAGNI** — no code for hypothetical future needs.
- **SRP** — one function/class, one responsibility.
- **Fail fast** — validate at boundaries; trust internal code.
- No dead code, commented-out blocks, or unused imports.
- Every third-party import must have an explicit entry in `pyproject.toml`. Use extras when the
  runtime feature requires them (e.g. `elasticsearch[async]`).

## RFC 5322 compliance and forensic recovery

For **every code change**, consult [RFC 5322](https://www.rfc-editor.org/info/rfc5322/)
and check the affected behavior against its applicable syntax and semantics.
Record the sections consulted and the compliance checks performed in the change
summary; if the change has no message-format impact, explicitly explain why.
Check applicable errata and updates linked by the RFC Editor, and related
standards when the change concerns SMTP trace fields or MIME.

Distinguish syntax permitted for newly generated messages (sections 2 and 3)
from obsolete syntax that receivers must still parse (section 4). Consult
section 5 for security considerations. Do not label an accepted obsolete form
invalid solely because it must not be generated in new messages.

This is a forensic parser: malformed input can deliberately exploit differences
between parsers to evade security tools. For nonconforming messages:

- Recover as much content as can be interpreted safely, preserving suspicious
  display text, addresses, headers, and payload evidence. Do not silently discard
  or normalize away data that could expose an evasion attempt.
- Surface violations through `has_defects` and the relevant structured defect
  metadata. For address headers, preserve `address_header_defects` entries with
  `reason`, `raw`, `recovered`, `candidates`, `header`, and `occurrence`.
  Successful recovery must not erase the defect or imply RFC compliance.
- Keep ambiguous or incomplete evidence distinguishable from selected values.
  Never promote an address found in display text or a comment over a complete
  structural mailbox. Preserve occurrence context for repeated headers.
- Report observable defects and conflicting interpretations; malformed syntax
  alone does not prove malicious intent.
- Keep existing resource, path, subprocess, and trust-boundary safeguards.
  Recovery must not introduce crashes, unbounded amplification, unsafe side
  effects, or fabricated attribution. Use controlled errors when safe recovery
  is impossible; the fail-fast principle must not become blanket rejection of
  recoverable malformed mail.

For parsing changes, cover conforming input, applicable obsolete syntax, and
malformed/adversarial variants with regression tests. Assert both recovered
content and defect metadata, including cases where no unambiguous recovery is
possible. Check that valid neighboring fields or list members remain intact.

Example of required recovery behavior (address syntax: sections 3.2.3, 3.2.5,
and 3.4). Preserve the misleading unquoted display name as evidence, select the
address inside angle brackets, and expose the invalid display name:

```python
import mailparser

mail = mailparser.parse_from_string(
    "From: billing@trusted.example < billing@vendor.example >\r\n\r\n"
)
assert mail.from_ == [("billing@trusted.example", "billing@vendor.example")]
assert mail.has_defects is True
assert mail.address_header_defects == [
    {
        "reason": "invalid-display-name",
        "raw": "billing@trusted.example < billing@vendor.example >",
        "recovered": True,
        "candidates": [
            {
                "display_name": "billing@trusted.example",
                "address": "billing@vendor.example",
            }
        ],
        "header": "from",
        "occurrence": 0,
    }
]
```

## Python Style

- Follow PEP 8. Use 4 spaces, never tabs.
- Lines: 79 chars for code, 72 for comments/docstrings.
- `snake_case` for functions/variables, `CapWords` for classes, `UPPER_CASE` for constants.
- Imports order: stdlib → third-party → local.
- Add docstrings to all public functions, methods, classes, and modules (params, return values,
  exceptions).

## Commands

```bash
uv sync                  # install all dependencies
uv run pytest            # run all tests
uv run pytest tests/test_mail_parser.py -k test_valid_mail  # single test
uv run ruff check .      # lint
uv run ruff format .     # format
uv run pre-commit run --files AGENTS.md CLAUDE.md README.md  # selected files
make pre-commit          # all tracked files
make check               # lint + tests
make build               # clean + build wheel/sdist
```

## Architecture

**Package layout**: `src/mailparser/` (src layout, Python 3.9+, stdlib-only core;
optional Outlook dependencies are installed with `uv sync --extra outlook`).

### Module responsibilities

| Module          | Role                                                                  |
| --------------- | --------------------------------------------------------------------- |
| `core.py`       | `MailParser` class + `parse_from_*` factory functions                 |
| `addresses.py`  | Forensic address scanner and recovery diagnostics                     |
| `received.py`   | Context-aware lexical scanning of SMTP trace clauses                  |
| `dates.py`      | Date semantics, obsolete forms and occurrence-aware diagnostics       |
| `structure.py`  | Text drawing of the message structure (headers, hops, MIME tree)      |
| `utils.py`      | Stateless parsing helpers (address, received headers, date, encoding) |
| `const.py`      | Compiled regexes, header sets, clause splitter                        |
| `exceptions.py` | Custom exception hierarchy                                            |
| `__main__.py`   | CLI entry point (`mail-parser` command)                               |
| `__init__.py`   | Re-exports public API                                                 |

### Key design patterns

**Dynamic attribute access via `__getattr__`**: `MailParser` exposes every header dynamically.
Three access modes are supported for any attribute `X`:

- `parser.X` → Python object (str or list)
- `parser.X_json` → JSON string
- `parser.X_raw` → JSON array of stored field values for dynamic attributes

Address headers listed in `const.ADDRESSES_HEADERS` (`from`, `to`, `cc`, `bcc`, `reply-to`,
`delivered-to`) return `list[tuple[str, str]]` (display_name, email) instead of plain strings.

**Never resolve a header name with `getattr`, and never rewrite it**: `__getattr__` serves names
the *caller* types, so it may fold `_`→`-`, honour the `_json`/`_raw` suffixes, and use `getattr`
to reach computed parts (`attachments_json`). Names taken from a parsed message must go through
`MailParser._header_value()`, which looks the name up literally in the header index and never
touches a Python attribute. Both halves matter:

- Python looks up real class attributes before `__getattr__`, so a sender naming a header `Parse`
  or `Headers_json` otherwise picks which attribute is read — a bound method lands in the parsed
  mail, or a property re-enters itself. Excluding individual names from a key set is not a fix;
  that is what let `Headers_json` through after `headers` was excluded.
- Suffix handling on a wire name is an amplifier and an evasion: each `_json` re-serializes the
  previous result (five input bytes per doubling of the output), and `Subject_json:` reports the
  value of `Subject` while silently dropping its own.

**Header indexes**: `_build_header_index()` maps lowercased names to policy-fetched values for
Received and trust checks. `_stored_headers` retains stored text for address parsing and dynamic
`*_raw` JSON. Keep both indexed once per parse. `Message.get_all()` is a linear scan, so the one
call per distinct name previously made by
`_make_mail()` cost O(distinct × total) on attacker-chosen names. Look up via the index inside any
loop over header names.

**Forensic address parsing**: `addresses.py` scans structural delimiters in a single pass,
respecting quotes, escapes, nested comments and domain literals. `utils.get_addresses()` adapts
input and delegates to it. Complete angle-addrs have precedence over display text;
incomplete/ambiguous items are evidence, not selected mailboxes. Never search display names/comments
for bare addresses or reintroduce the old overlapping fallback regex (ReDoS). Parsing a malformed
list member must not change the interpretation of its neighbours. `core.py` caches address results
and recovery diagnostics once per parse, examining every header occurrence while retaining
first-occurrence semantics for address properties. `address_header_defects` is reserved computed
metadata; literal wire headers with that name remain accessible through `headers`/`message`. An
encoded word is decoded only when `addresses.has_invalid_encoded_text()` is false, in the address
path (`_decoded_word`) and in the unstructured path (`utils._header_text_chunks`):
`base64.b64decode` silently drops characters outside the alphabet, so a word like `=?utf-8?b?!!!!?=`
would vanish with no defect, and an empty encoded-text (`=?utf-8?b?==?=`, `=?utf-8?q??=`) is no
encoded word (RFC 2047 section 2): `Pay=?utf-8?b?==?=Pal` must not read as `PayPal`. Keep one check
for both paths, built on the linear `const._BASE64_PAYLOAD_RE`; the same holds for
`addresses.is_delimited()` (RFC 2047 section 5: a glued word is reported as
`undelimited-encoded-word`, never decoded into the address path) and for the
whitespace-tolerant `const._SPACED_ENCODED_WORD_RE` (`invalid-encoded-word`, and
`encoded-word-in-quoted-string` for a complete word inside a quoted display name, kept
literal and found by one anchored match per `=` in `_display_source()`), whose
payload stops at `?` so a failed attempt never reads past the next one; a decoded
control character (TAB excepted) keeps the address word literal and is reported in
both paths, and the unstructured path reports one entry per reason and header;
`binascii.a2b_base64(strict_mode=True)` is not available on Python 3.9 and 3.10.
A charset name taken from the message reaches a codec only through
`addresses.is_charset_name()` (RFC 2978 section 2.3: 1 to 40
`mime-charset-chars`, no registry lookup, linear), for an encoded word in
both paths (`encoded_word_charset()` copies at most 41 characters of the
token) and through `utils.checked_charset()`, which raises
`InvalidCharsetName` (a `LookupError`) so that every recovery for an unknown
charset applies: `codecs.lookup()` folds any other character into `_`
(`utf-8é` is `utf-8`) and Python 3.15 warns about a non-ASCII name
(a `ParserErrorDefect` under `-W error`). `RecoveringMessage` overrides
`get_content_charset()` and `get_filename()` for this, and checks the charset
of an RFC 2231 boundary, of `set_payload()` and of a surrogate-escaped body;
the unstructured path reports `invalid-encoded-word: invalid-charset-name`
and keeps the well-formed unknown name on `LookupError`.
`checked_charset()` also refuses `punycode` (`addresses.is_punycode()`, through
`codecs.lookup()` so every alias; `PunycodeCharset`, a `LookupError`, detail
`invalid-encoded-word: punycode-charset`) as a decode charset: the stdlib decoder
copies the whole text once per inserted character (CWE-407; 640 KB took 14 s).
The address path tests `is_punycode()` next to `is_charset_name()`; every other
position recovers as for an unknown charset. `idna` decodes in linear time and stays.

**MIME tree and drawing**: `mime_tree` is a flat list; entry `i` is the `part N` of defect
messages and names its `parent` (ADR 0002). `parse()` keeps one small `_PartRecord` per part
(roles, attachment position, size) and the entries are built on first read: most callers never
read the tree, and the number of parts is chosen by the sender. It is a computed property kept
out of `mail`/`mail_json`, whose output must not change. Walk, build and draw iteratively
(`_walk_with_parents()`): nesting depth is chosen by the sender, so never recurse over parts.
Every string in the tree must encode as UTF-8; a value decoded with a sender-chosen RFC 2231
charset can hold lone surrogates (`mime_boundary()`). Reading the tree must not change the
message (`_decoded_size()` discards the defects decoding adds). In `structure.py`
every value taken from the message reaches the output only through `_visible()`, which escapes
control, ANSI, bidirectional and zero-width characters and stops at a column limit; never format
message text into the drawing directly. The command line prints header text through `structure.printable_text()` (the same
escaping, no column limit) and JSON through `printable_json()` (`\uXXXX` escapes, same data); only
the body asked for with `-b` is printed as it is. A warning mark means a recorded defect, never a heuristic.

Every attachment `payload` must encode as UTF-8, whether the message was parsed from a str or
from bytes. `MailParser._utf8_payload()` makes the one check, a single `encode("utf-8")` that
does more only when it fails, and records `PayloadEncodingDefect`. Base64 text gets U+FFFD, never
`\uXXXX`: `u`, `d` and the hex digits are base64 characters and would change the decoded octets.
A container whose text holds surrogate escapes only becomes a binary attachment, the base64 of
`payload.encode("utf-8", "surrogateescape")`, so `write_attachments()` writes the wire octets and
the hash of the file is the hash of the wire; `literal_text()` (`\uXXXX`) is used only for a
surrogate that stands for no octet, which only a str input can hold. The original octets stay in
`mail.message` and `message_as_string`; never rewrite the message. A text leaf (7bit, 8bit, quoted-printable,
attachment or body) whose str payload cannot encode to ASCII with `surrogateescape` (a non-ASCII
character, or a surrogate with no octet) is rewritten by the email package to `raw-unicode-escape`
text, and the hash differs from the one of the same message parsed from bytes;
`_check_wire_surrogates()` tests the stored text with that one `encode`, counts rewrites
only on failure and records `PayloadEncodingDefect`
with the number of code points above U+007F, which `raw-unicode-escape` rewrites together once the
encode fails (U+0080..U+00FF become one Latin-1 octet, the rest, octet escapes included, become
`\uXXXX` text), keeping the stdlib value. Never call it for a base64 attachment: `_utf8_payload()`
reports that one.

**UUEncode**: `uuencode.UuencodeRecovery` scans each leaf once after the primary body and
attachment views. Only complete independent additional blocks become files. Keep
`payload_encoding_defects` reserved and the framing defect visible even after recovery.
Use the same attachment writer for every file. Never apply the block mode or use a
block name directly as a path. Keep the per-message file and byte limits, bounded residual
text and source-part links. See [UUEncode recovery](docs/forensic-recovery.md#uuencode-recovery).

Header values read from a
message of the caller go through `utils.fetch_header()`, shared by `_build_header_index()` and
`get_header()`; it falls back to `RECOVERING_POLICY` on any exception of the caller's policy, the
header registry included (`From: "` raises `IndexError` from the stdlib).

**Parameter recovery**: every message the parser builds is a `utils.RecoveringMessage`, never a
plain `Message`: `from_string()`, `from_bytes()`, `from_file()` (Outlook included), the epilogue
recovery and `mime_header_view()`. The email package uses parameters on its own, where no caller
can catch what an RFC 2231 value raises: `get_boundary()` in the feed parser, `get_boundary()`,
`get_param()`, `get_payload()` and `set_payload()` in the generator. Four values raise: a charset
that refuses the octets (`boundary*=undefined''x`), sections with and without a number (`name*`
next to `name*1`, before 3.13.18, 3.14.10 and 3.15.2), a section number longer than `int()`
converts, and the `(charset, language, value)` tuple of an RFC 2231 charset where a codec name
is expected. The class overrides `get_boundary()`, `get_payload()`, `set_payload()` and
`_get_params_preserve()`; the last is private, but it is the one method every parameter accessor
reads through, and a test fails if a Python release changes that. `get_payload()` also covers
Python 3.9 and 3.10, where a str body holding a surrogate that stands for no octet, or a
non-ASCII character next to an escape, makes `Message.get_payload()` raise `UnicodeEncodeError`:
with `decode=True` the body is read through a `_reading_copy()` whose payload carries the
`raw-unicode-escape` octets later releases fall back to, and without it the text is returned as
it is, so every supported Python returns the same value. A well formed value is read
as `Message` reads it, a malformed one as `Message` of 3.13.18, 3.14.10 and 3.15.2 reads it.
`set_payload()` raises `LookupError` when the tuple names no codec, so that `as_string_safe()`
falls back to bytes instead of writing a lossy body under an empty transfer encoding.
It raises it for `punycode` too (`checked_charset()` refuses it): the generator
re-encodes a text body that holds surrogates with the declared charset, and that encoder costs the
length times the distinct code points (CWE-407; 47 KB took 21 s). The bytes pass writes the octets
as they are; no other text codec is slow.

Every message the parser builds also carries `utils.RECOVERING_POLICY`, a `Compat32` whose
`header_fetch_parse()` returns a Header whose `str()` is the text for a str value that
`Header.encode()` refuses: a surrogate outside U+DC80..U+DCFF, or a non-ASCII character next to
one, which only `parse_from_string()` input can hold. The email package calls `str()` on fetched
values itself, in `get_content_type()` while parsing and in `get_payload()` and `get_params()`
while reading, where no caller can catch it. Pass the policy to every `message_from_string()`,
`message_from_bytes()` and feed parser: the parts of one message must share one policy object,
which `_refusing_parts()` compares by identity, and `isinstance(policy, Compat32)` decides the
line-length rule there.

A parameter is malformed, on every Python, when its RFC 2231 sections come with and without a
number, repeat a number, or come more than once without one: releases differ in what they
raise and in how they order equal numbers. `_renumbered()` orders the sections as the fixed
releases do and numbers them again from 0, which every release reads the same way. The defect
must not depend on the Python version either: `mime_header_view()` reports
`invalid-parameter-continuation` from the structure of the list, `mime_boundary()` reports
`invalid-boundary-parameter`, both as the `MimeHeaderDefect` of that part, never recorded on
the message. An undecodable boundary is the percent-decoded value read as Latin-1, which is
what the email package returns for a charset it does not know. The legacy single-part
epilogue fallback reports descendant diagnostics on the recovered part as `sub-part N: ...`.
Structural continuation and nested close-clash recovery give descendants their own tree entries.

All parameter lists go through `_read_params()`, behind a cache of 8 header values. The cache
spares the split, which is quadratic in some Python releases, to accessors that read one value
in a row: the feed parser, the helpers of one `parse()` iteration, the generator. It does not
make a value split once per message: an entry is evicted when 8 other values are read in
between, and a message with many containers splits a value again in a later phase. Never
return the cached tuple itself. The cache holds text of the message, so `_forgets_parameters`
empties it when `_parse_guarded()`, `parse()`, `_build_mime_tree()` or `message_as_string`
ends, whether it returns or raises; an accessor the caller runs later on `mail.message` fills
it again, with at most 8 values.

Read a filename, charset or boundary through `mime_filename()`, `mime_charset()` and
`mime_boundary()`: `get_filename()` and `get_content_charset()` still raise on an undecodable
value, which is how the helpers detect it. The helpers accept a plain `Message` from
`MailParser(message)` and read it through `RecoveringMessage.reading()`; the caller's parts are
not replaced. `parse()` and its helpers never call the email package's accessors on a part of
the caller either: `_PartRecord.view` is `RecoveringMessage.reading(part)`, the part itself when
the parser built it, otherwise a header-only copy under `RECOVERING_POLICY` with the
Content-Type, Content-Disposition, Content-ID and Content-Transfer-Encoding headers, the default
type and a reference to the payload. The caller's part is never changed and its policy is never
replaced. `_build_header_index()` fetches each value through the policy of the message and,
when that raises `UnicodeEncodeError` (also in the `str()` of the value, which compat32 defers),
through `RECOVERING_POLICY`; `get_server_ipaddress()` and `received_raw` read the index, never
`get_all()`. `raw_payload()` reads through `RecoveringMessage.reading()` too, whose
`get_payload()` handles the `TypeError` the plain accessor raises for an RFC 2231 charset on an
8-bit body. `as_string_safe()` never runs the generator on a plain `Message` of the caller: it flattens
`RecoveringMessage.flattening_copy()` of it, an iterative O(parts) copy of the subtree (raw headers,
default type, preamble and epilogue copied, a leaf's payload shared, a container's payload a new
list) under `RECOVERING_POLICY`, so the caller's parts are never changed and no
`TypeError` leaves the stdlib generator. It must not use the raw-bytes fallback for a charset
error: that fallback is not text, and a charset that could have been applied must never reach it.

**Headers are written as stored**: `RecoveringPolicy.fold()` writes a str value as the feed parser
stored it, never through `email.header.Header`: its `encode()` is quadratic in the length of a value
when lines have no limit (the budgeted flattening of an attached container, `as_string()`), and it
turns non-ASCII text into encoded words the sender did not send. Lines split only at CRLF, CR and LF,
never with `str.splitlines()` (a form feed or U+2028 is no break to the feed parser; that mismatch
made `Header.encode()` refuse the header). An ASCII value with a line limit still goes through
`Compat32`; without a limit `_compat_lines()` reproduces its output in linear time (a test compares
the two). A break not followed by white space (only a caller-built message holds one) becomes a
continuation line, never a header, blank line or delimiter. `fold_binary()` writes the same text as
`utf-8` with `surrogateescape`: the octets of a message from bytes, a lone surrogate from a str
raises and refuses the bytes pass. The octet boundary of `get_boundary()` is used in every pass, so
the delimiters are those of the header written.

**Header objects of the caller**: a compat32 message of the caller stores an `email.header.Header`
where the feed parser stores a str, and `str()` of an `unknown-8bit` one raises. Every reader of a
stored value takes text through `stored_text()` (the text of the chunks when `str()` raises,
a placeholder for any other value that refuses it): `fetch_header()` (so the header index, `headers`
and `mail_json` hold str), `text_items()` for the loops over `raw_items()`, `literal_text()`,
`mime_header_view()` and `SerializationBudget`. Never call `str()` on a value taken from
`raw_items()`.

**Flattening fallback**: when a part refuses its charset, `as_string_safe()` writes the containers
around it by hand and flattens their sub-parts one by one. The container is written as the generator
writes it (`_delimited()`: preamble, `--boundary` before each sub-part, `--boundary--`, epilogue; an
empty boundary gives `--` and `----`; a multipart of the caller with a list payload and no boundary at
all is the empty boundary too: `RecoveringMessage.get_boundary()` returns it under `_FLATTENING`, so every
pass writes `--` and `----` and stores nothing, where the generator would invent a random boundary on every
read; a part that is no multipart keeps its sub-parts one after the other),
and each header goes through `policy.fold()` (`_folded_header()`), checked as the generator checks
it: a fold that raises, does not end in a line break or leaves a line that is no continuation gives
way to `RECOVERING_POLICY.fold()`, so a caller-built break is never a header, blank line or
delimiter; a value that is not a str (an `email.header.Header`) is read through `stored_text()`
first, which never raises, and goes the same way. A pass that fails must not be repeated
at every level: that cost the size of the message times its depth on `message_as_string`.
`_refusing_parts()` reads the parts a failed pass went through from the frames of
`Generator.flatten` in the traceback (locals `msg` and `policy`), and those parts skip the pass.
A header the generator will not fold (a policy that is not `RECOVERING_POLICY`; that one
refuses none) is refused the same way, and is no charset error:
`Header.encode()` takes a form feed for a line break, which the feed parser does not
(`HeaderWriteError`, `HeaderParseError`). Catch `_FLATTEN_ERRORS` around a pass, never the
charset errors alone: the error left `parse_from_bytes()` below an attached container. A part
refused for a header skips the bytes pass too: before its own fix the bytes generator writes
that header with the line break, which a sender can make a delimiter.
Three rules keep the output what it was:

- A part is named only when flattening it alone repeats the failed pass: same class and same
  policy object as the part the pass started from, and the same line length. Below
  `multipart/signed` the generator drops the length limit, and a policy other than `compat32` may
  refuse there a header it folds when the part is flattened alone.
- Nothing is skipped when a `SerializationBudget` is passed: at parse time every pass is debited,
  also one that fails, and the debit decides which containers reach the resource limit.
- Add no stack frame per nesting level and catch no `RecursionError` there: the depth at which
  `message_as_string` raises `MailParserRecursionError` must not move. A frame without the
  expected locals names no part; it costs a pass, never another output.

A pass must not rewrite the message: the generator takes an empty boundary (`boundary=""`,
`boundary*=utf-8''`, only whitespace) for a missing one, invents another and stores it with
`set_boundary()`, which changed `mail.message` on a read and during `parse()` below an attached
container. Run every generator pass inside `_keeping_empty_boundaries()`: there
`RecoveringMessage.get_boundary()` returns the empty boundary as a string that is true, so the
delimiters written are the `--` and `----` the message has, and outside a pass it returns the
plain `""`. Do not save and restore headers around a pass instead (finding the parts is a scan
of the subtree at every call, and the text holds a random boundary); a plain `Message` of the
caller is flattened through its `RecoveringMessage` copy, so the invented boundary of a part
without one lands in the copy and is a new random value on every read. Keeping the empty boundary is recovery, not
compliance: `mime_boundary()` reports it as `invalid-boundary-parameter: empty` (`missing` for a multipart with a list
payload and no boundary parameter; a str payload is the stdlib's recovery and keeps
`NoBoundaryInMultipartDefect`) on that part (RFC 2046 section 5.1.1), and only for a `multipart/*` part. It also
reports a non-empty boundary outside that grammar (`_boundary_violations()`: characters outside bchars, more than 70
characters, trailing space; one defect per part that names every violated rule in that order and
quotes `raw=` once, so an attacker-sized boundary is not repeated per rule; checked on the
declared value before `get_boundary()` strips trailing whitespace, a value its charset cannot
decode on the Latin-1 fallback). The report never changes how a part is split, and both entry points
split alike. `BytesParser` keeps the octets of a non-ASCII boundary as surrogate escapes in the header
and in the body lines, but `compat32` fetches the header as an `unknown-8bit` Header whose `str()` shows
U+FFFD for each escape, so `--` + boundary matched no line and the parts behind it stayed hidden from
the bytes entry point only. `RecoveringMessage.get_boundary()` reads the first Content-Type again as
stored (`_octet_boundary()`, through `_RAW_POLICY` and the same `_decoded_boundary()`) when the fetched
boundary holds U+FFFD and the stored value holds an escape; an ASCII boundary, or a U+FFFD the sender
wrote, takes the path it always took. A percent-encoded RFC 2231 boundary (`boundary*=iso-8859-1''%E9`)
is decoded text, which no escaped body line matches either. Every part of a message from
`parse_from_bytes()` / `parse_from_file()` is a `utils.BytesMessage` (a `RecoveringMessage`, so the
policy and `_refusing_parts()` see no difference), a str message's parts stay `RecoveringMessage`; the
epilogue recovery builds its part with `type(root)`. `BytesMessage.get_boundary()` returns the
percent-decoded octets as `octets.decode("ascii", "surrogateescape")` (the Latin-1 text `decode_params()`
holds, encoded back with `surrogateescape`, read from the stored header when the fetch showed U+FFFD),
the form of the body lines and the faithful one: `%E9` is the octet E9, not the C3 A9 of the decoded `é`.
It is used in every pass, `_FLATTENING` included, so `message_as_string` writes `--` + the wire octets
(escapes in the text, `encode("utf-8", "surrogateescape")` gives the wire) and an attached container goes
through `_utf8_payload()` as before. `mime_boundary()` still reports the declared value, and
`_EnclosingBoundaries` compares the same form for every part. A plain `Message` of the caller carries no
marker (its entry point is unknown) and keeps the decoded text.
The octets are read with the one codec `utils.boundary_codec()` names, shared with the str
path: `us-ascii` when no charset is declared, the charset when it is a codec, and Latin-1 for the
empty charset, a name outside RFC 2978 section 2.3, punycode and an unknown name.
`_without_trailing_space()` uses it and never the codec registry directly, which reads `utf-8@`
as `utf-8`.
A boundary that is empty as text (`boundary*=utf-7''+ACA-`) is returned as the parent returns it,
the declared empty boundary, whatever its octets are: its delimiter is `--` on both entry points.

A nested boundary that `--B` or `--B--` matches against the delimiter of an enclosing multipart (the
inner boundary equals an ancestor's, or an ancestor's plus `--`) ends that ancestor at the first
delimiter of the inner part (RFC 2046 section 5.1.1). `parse()` reports it on the inner part as
`invalid-boundary-parameter: matches the delimiter of part N; raw=...`, `N` being the innermost
matching ancestor. `_EnclosingBoundaries` finds it in O(1) per part: a stack popped as the iterative
walk leaves a branch and a dict from boundary to the indices that declare it; never climb the parent
chain, whose length the sender chooses. Recovery is the epilogue path only. An inner boundary equal
to the ancestor's is recovered from the root epilogue. For an inner `ancestor--`, `parse()` computes
the clashes before the recovery (`clashes`, one `_enter_enclosing()` walk) and
`_recover_close_clashes()` reads the epilogue of that ancestor (`.epilogue` of part N, the root's
included, which the equal-boundary recovery then skips): the sub-parts delimited by `--B--` lines up
to the first `--B----` line (a single regex search; the whole epilogue when it is missing), built
into one text with a synthetic header, the first Content-Type of the inner part as stored
(`_container_type()`: subtype and parameters are the wire's; only when a line break in it has no
white space after it, or it is empty, the header is `multipart/mixed` with the boundary quoted; a
boundary with CR or LF never matches a line) and parsed once by `_recover_part()`, the
`epilogue-recovery` unit of part N. The rebuilt container and its descendants are entries of the
tree (`_listed_subparts`, so no `sub-part` report is repeated), parent the inner part. An ancestor
is clashed by any number of siblings that declare `ancestor--`: its epilogue is read once, by the
last of them (the close delimiter ended the ancestor inside that one), or N siblings would multiply
body and attachments by N (CWE-405). The epilogues read add up to the message. `message.epilogue` is
never rewritten.

**Received header parsing**: `utils.receiveds_parsing()` uses the shared scanner in
`received.py` for RFC 5321 clause keywords and the timestamp separator. Delimiters
inside comments, quoted strings, domain literals and angle addresses are not
structural separators. `get_from_clause()` uses the same scanner. Output is
ordered first-hop first. Unparseable headers retain their original `raw` value;
ambiguous syntax also produces `received_header_defects` with occurrence context.

**Sender-IP attribution fails closed**: `get_server_ipaddress()` walks trust-matching `Received`
headers only while a hop names a *private* IP (an internal relay); a hop naming **no** IP ends the
search with `None`. Never resume the walk on that case — older `Received` headers are written by
the sender, so "extraction failed" would become "returns the sender's chosen IP".

The threat that shapes every rule below: a server that records a HELO name of several words as it
is. The sender then writes comments, quoted strings and clause keywords into the header, in front
of the text the server writes next (`(rdns [ip]) by mx ...`), and later fields of the sender (the
recipient, the authenticated user) can close what the name opened. **Text cannot be classified by
what it looks like** — a closed `[...]` pair the sender wrote is byte-identical to one the MTA
wrote, and `EHLO [8.8.8.8]` is a form RFC 5321 §4.1.3 requires. So the rules ask where an address
stands, count the addresses, and return none when two readings exist: do not choose one, and record
`ambiguous-sender-address` for the hop at parse time, trusted or not.

Which clause is read (`utils.clause_sender_addresses()`):

- only the `from` clause, and only when `by` follows it and comes once among the top-level clauses,
  the order of RFC 5321 section 4.4. `from x ([8.8.8.8]) by z (rdns [ip]) by mx` ended the clause
  inside the name, before the comment of the server, and returned `8.8.8.8`; with `via`, `with`,
  `id` or `for` the same. Test "the next clause is `by`" and "one `by`", not "one `from`": IBM
  writes `for <x> from <y>`;
- the `by` clause must not hold the word `by` again inside a comment or a quoted string
  (`_BY_WORD_RE`): one opened after the sender's `by` and closed by a later field hides the `by` of
  the server. The clauses after it are not searched: Exim writes the envelope sender there, and
  `<"x by q"@evil.example>` would let every sender take the address away from a hop that is in
  order. Known residual: a name with two keywords (`... by mx with q (`) whose comment a later
  field closes, on a server that writes both as they are.

What is read inside it (`utils.from_clause_addresses()`):

- the **first token** is the HELO name, whatever its shape, and is never a candidate;
- **every other address of the clause is a candidate, wherever it stands**: in a comment, in a
  quoted string, bare. Asking for an address "inside a group" dropped the address of the server
  when a quote opened in the name ran over its comment, and kept the sender's;
- the clause must name **one address**, however many times (`_address_key()` compares the parsed
  addresses): two different candidates make it ambiguous. A server writes sender text after its
  finding (Postfix `(Authenticated sender: x)` and `(Client CN "x")`, Courier `(AUTH: LOGIN x)`,
  Exim `ident=x`) and before it (a multi-word HELO, a reverse name, an ident user), so neither "the
  last" nor "the first group" is the server's: the last returned `8.8.8.8` for
  `(rdns [ip]) (Authenticated sender: 8.8.8.8)`, the first would for `evil (8.8.8.8) (unknown [ip])`.
  `(HELO [192.168.1.2]) (ip)` is ambiguous for the same reason: a HELO word before a literal is a
  marker or a host named so;
- inside a **comment with a HELO marker** (`(helo=x)`, `(account a@b HELO x)`, found structurally
  by `received.helo_argument_spans()`; the words are `helo`, `ehlo` and `ehelo`) two things are
  read. The **argument** is the one word after the marker (`_argument_token()`; empty for
  `(HELO )`, which qmail writes, and when a comment stands in its place): an address in it is the
  name the sender gave and is left out. The **first token** of a comment whose marker comes later
  is a candidate: Exim writes the connection address there (`([ip]:port helo=x)`). An address
  anywhere else in that comment makes the clause ambiguous. Between the first token and the marker
  CommuniGate writes the account of the sender (`(account 8.8.8.8@evil.example HELO x)` returned
  `8.8.8.8`) and a server that wrote `(rdns [ip] helo=x)` would put its finding. After the argument
  Exim writes the ident reply, and a marker the sender left open (`(helo=y` at the end of a HELO
  name) is followed by the comment of the server itself. A marker that opens a nested comment
  opens nothing of the server's (`(account 8.8.8.8 (helo z) HELO y)`), and one glued inside the
  first token keeps its argument left out (`rdns(helo=8.8.8.8).example`). A marker word followed
  by a group, without `=`, is a host of that name where it opens a comment, the top-level one or
  a nested one: with a comment left open by the sender, `(y (helo [ip]) ...`, the reverse name
  `helo` turned the address of the server into an argument. Do not test the shape
  of the text instead (`8.8.8.8` alone, `[8.8.8.8]@evil` and `ident=8.8.8.8` pass any lexical
  check, and qmail's `(user@ip)` fails one);
- an address **inside a longer name** is no candidate (`_is_address_token()`: a match touched by an
  ASCII letter, digit, `.`, `-` or `_`; `:` too for IPv6). Reverse names hold addresses, often
  reversed (`static.4.3.2.1.clients.example [1.2.3.4]`), and would make most such hops ambiguous.
  This is the one lexical test, and it only tells a name from an address written on its own, never
  the server from the sender. Keep the characters ASCII: the attribution reads the header index and
  the parse reads the stored text, and an octet outside ASCII is a letter in one and U+FFFD or an
  escape in the other. `REGXIP` uses `[0-9]` for the same reason and because `\d` matches the digits
  of every script;
- IPv4 and IPv6 matches are merged **positionally**, never family-first: choosing IPv4 first let
  one private literal at EHLO suppress the IPv6 scan and hide the real sender.

Use ordered span lookup for IP candidates: rescanning all comment groups for
each candidate makes attribution quadratic on attacker-chosen trace fields.

Only concession: `from [ip] (helo=x)` (Exim/CommuniGate), where the first token is the address the
server found. It is accepted when there is no other candidate, the first token is a literal, `[ip]`
or `[ip]:port` (`_is_literal_token()`), and the clause is that layout and nothing more
(`_is_token_and_comment()`: the token, one comment with no comment inside, nothing else). A bare
address there is a name: qmail writes the reverse name of the client first and `(ident@ip)` last,
and an ident reply `helo=x` returned the name for `from 8.8.8.8 (HELO x) (helo=x@1.2.3.4)` and sent
the walk on for `from 10.0.0.1 ...`. The residual is a sender who greets as `[8.8.8.8] (helo=x)`
on a server that records it as it is and writes no address of its own. For the same reason
`split_received()` reads a SendGrid date (no `;`) only where it ends the header: one in the middle
of a HELO name cut the clauses after it off. Keep marker recognition inside the structural scanner;
do not reintroduce regex lookbehind patches for each new HELO layout.

The parse and the attribution read the same clauses the same way: `parse_received()` gives the
clauses it split to `clause_sender_addresses()` for every hop (no pre-filter on the text: any
clause can be ambiguous), and `get_server_ipaddress()` gives it the header as stored. Only the
trust string is compared with the NFC text, never the structure: NFC joins `=` or `>` with U+0338
into another character, and `helo=` stopped being a marker for the attribution alone. A candidate
that `ipaddress` refuses (`01.2.3.4`) ends the walk like a missing one; only a private address is
an internal relay. The words the scanner knows are ASCII: `received._KEYWORD`,
`const._IPV6_TAG_RE` and `const._SENDGRID_DATE_RE` use `re.ASCII`, or `wıth` and `ıPv6:` (U+0131)
are a keyword and the tag for a str and not for the same octets, which the header index holds as
U+FFFD.

The clause is scanned with `const.IPV4_TOKEN_RE` and `IPV6_TOKEN_RE`, the two address patterns
behind a lookbehind for a name character: the plain `REGXIP6` tries every offset of
`ffff:ffff:ffff:` (0.5 s per megabyte) for matches the name test drops, and the scan runs on every
hop of every parse. The `IPv6:` tag is blanked with `/`, no space and no name character.

**Unexpected-exception nets**: two nets keep an unexpected exception from leaving the documented
hierarchy (CWE-248). The outer net turns any `Exception` that is not a `MailParserError` into
`MailParserUnexpectedError`, chained with `from`, with the class name and a message bounded to
200 characters (never the traceback, which goes to `log.error`): `_parse_guarded()`, and
`_unexpected_errors_guarded()` on `parse()`, `get_server_ipaddress()`, `_dynamic_value()` (the
body of `__getattr__`, after the name check, so `AttributeError` for a private name stays) and the
computed properties. The inner net is `utils.UnitGuard`, one context manager used for every unit:
one address header occurrence, one Date occurrence, one Received header and the date of one hop
(`receiveds_parsing()` and `receiveds_format()` take `on_error`), one header value to decode, one
MIME part (`_prepare_part()` marks `_PartRecord.failed` so `_parse_part()` skips failed parts),
and epilogue recovery (`epilogue-recovery`, attributed to the epilogue's owner). The bounded
continuation reader reports its depth limit on the root and keeps earlier entities. In the legacy
recovery path, `_nesting_guarded` maps an escaping `RecursionError` to `MailParserRecursionError`
on every entry point, including `MailParser(message)` and direct `parse()`. The walk of
`_EnclosingBoundaries` (`_enter_enclosing()`) runs outside the guarded unit, so a failed container
cannot desynchronise it. Each entry of `_build_mime_tree()` is a unit too (`mime-part`, `raw` the declared
Content-Type and Content-Disposition from `_declared_headers()`, each escaped and bounded on its
own (`bounded_lines()`, which also sets `truncated`) so a long Content-Type cannot push the
filename out, read through `stored_text()` because it runs outside the guard and must never raise
on a `Header` of the caller): a failure gives `_minimal_entry()`,
and `_PartRecord.failed` (set by either walk of `parse()` and by the sink of the tree, which a
rebuild after a pass-through error repeats) keeps the failure from being recorded a second time.
A failure only the tree has is recorded on first read of `mime_tree`, and `_record_parser_error()`
refreshes the defect keys of `mail` and `mail_partial` (`_set_defect_keys()`) when they exist. A failed unit gives
an absent value, a `ParserErrorDefect` and an entry in `parser_error_defects` through
`_record_parser_error()`, always with the bounded `raw`. Never catch `MailParserError`,
`RecursionError` or `MemoryError` in either net, and never guard a whole phase: only one unit, so
that its neighbours survive and no failure is silent. The guard adds no frame per nesting level.
`tests/test_fuzz_oracle.py` must find no `ParserErrorDefect` on mutations of `tests/mails/`, and no
`MailParserUnexpectedError` (a failure outside every unit) when it reads the parse, `message_as_string`,
`mime_tree`, `headers_json`, `received_json`, `get_server_ipaddress()` and the structure drawing.

**Epilogue recovery**: Scan the main multipart's epilogue for structural continuation separately
from `EPILOGUE_DEFECTS`, which gates legacy recovery for boundary clashes and empty boundaries.
Retain the original epilogue, report partial recovery and apply `_prepare_part()` to each recovered
node. See [epilogue recovery](docs/forensic-recovery.md#epilogue-recovery) for diagnostics and limits.

**Names on disk**: `write_attachments()` gives every attachment of a batch a name of its own
through `utils._deduplicate_filename()`, which compares names with `_name_on_disk_key()`: case
folded, in one normalization form (`NFD` of the case fold of `NFD`), without format characters
(category `Cf`) and without trailing dots and spaces, on every system. Win32 drops those from the last
component of a path, so `evidence.pdf.` followed by `evidence.pdf` was one file on Windows and the
second attachment replaced the first with no error, log or defect. Never make the key depend on
`os.name`: the output directory can be a share served by another system. Every name the function
looks up or stores goes through that one key, the `_1` candidates included. The Windows job of the
CI runs `tests/test_attachment_names_on_disk.py`, the only place where these names collide.

The key cannot hold every rule of every filesystem, so `_BatchNames.free()` also asks the
filesystem: one `os.stat()` per candidate, and a candidate that is a file written in this batch (the
set of `(st_dev, st_ino)` it keeps) or no regular file gives way to the next. Measured on
`windows-latest`: `a.txt::$DATA` and the short alias `EVIDEN~1.PDF` replaced the file written
before them, and a write to `NUL` was lost (`CON`, `AUX`, `COM1` are regular files in a directory
there; an older Windows that makes them devices is covered by the same test). A regular file the
batch did not write is the output of an earlier run and is replaced: do not turn the lookup into
"exists". Take both identities from `os.stat()` of the path, never one from `os.fstat()`.

The lookup is the second line, never the first: a rule the key does not hold makes every spelling
of one name start its own row of `_1` candidates and walk on disk the names the others took. APFS
reads both normalization forms as one name, HFS+ ignores format characters and reads the old
Georgian capitals as the modern letters (`_HFS_GEORGIAN`, the one class a scan of U+0021..U+2FFFF
found beside those), so with a key of
case and trailing dots alone 1000 spellings of an eleven-letter name cost 503 500 lookups, and past
a limit of attempts the sender chose which attachment was skipped. Put a new rule in the key when a
filesystem is found to have one. The lookups that find a name taken have one allowance for the
batch (two per attachment and `_SPARE_LOOKUPS`), so that a rule nobody knows yet costs the
attachments it hits, logged, and a linear number of lookups.

Two rules are applied at write time by `_disk_filename()`, used by `write_attachments()` and
`write_sample()`, and never by `_safe_attachment_filename()`: that one is the `safe_filename` of
the parsed mail, which must be the same on every system. Every candidate `free()` hands out must be
a name `_disk_filename()` leaves as it is, or `write_sample()` writes another file than the one
looked up and recorded: `..tar.gz` split into a root of one dot gave `._1.tar.gz`, written as
`_._1.tar.gz` and then replaced by an attachment of that name. `free()` refuses such a candidate,
and a test walks the candidates of generated names.

- On Win32 only (`utils._WIN32`), `< > : " | ? *` and control characters are written as `_`. The
  lookup cannot see a stream that does not exist yet (`a.txt` then `a.txt:s` hid the second payload
  inside the first file, and `a.txt` after `a.txt:s` deleted the stream). This rule may depend on
  `os.name`, unlike the key: the Win32 path parser reads the colon, not the filesystem, and a POSIX
  system stores it as a character of the name.
- No name starts with `._`, on any system: it gets a `_` in front. On a volume without extended
  attributes (FAT, exFAT, some shares) macOS keeps those of `a.txt` in an AppleDouble file
  `._a.txt` and writes it when `a.txt` is written, so an attachment `._a.txt` was replaced (measured
  on a FAT image), or set the attributes of the other.

**Outlook support**: `parse_from_file_msg()` prefers the optional `extract-msg`
Python backend (`uv sync --extra outlook`). When unavailable, it falls back to
the deprecated system `msgconvert` Perl tool (`libemail-outlook-message-perl`)
to convert `.msg` → `.eml`, then parses normally.

**File objects and standard input**: `from_file_obj()` parses what `read()` returns: a str through
`from_string()`, bytes through `_message_from_octets()`, the loop `from_file()` uses, which feeds
the parser 8192 octets at a time so the message is never held whole next to its parsed form (a
20 MB message with an 8bit attachment peaked at 304 MB read whole, 176 MB in chunks). Only an empty
read ends that loop: `None` from a non-blocking stream fails in `feed()` instead of ending the
message early. The command line passes `sys.stdin.buffer`, never
`sys.stdin`: the text layer decodes with the locale of the process, so an 8bit attachment got
another hash and a `PayloadEncodingDefect` a conforming message does not deserve, octets the
encoding does not allow ended the run with `UnicodeDecodeError`, and on Windows CRLF becomes LF
with no defect at all.

**Partial vs full mail**: `_make_mail(complete=True)` includes all headers found in the message;
`complete=False` restricts to `const.ADDRESSES_HEADERS | const.OTHERS_PARTS` (the "main" headers).
Accessible as `parser.mail` / `parser.mail_partial`.

### Adding new headers

To make a header always appear in partial output, add its lowercase name to `OTHERS_PARTS` in
`const.py`. Address-type headers (returning parsed name/email tuples) go in `ADDRESSES_HEADERS`.

If the new part is computed by a `MailParser` property rather than read off the wire, add it to
`COMPUTED_PARTS` as well — that set is exactly what `_make_mail()` is allowed to resolve through
attribute access.

## Workflow

After every change:

1. For code changes, perform the RFC 5322 review described above before
   implementation and verify the resulting behavior against it before reporting
   done. Include the RFC sections, recovery/defect checks, and any remaining
   compliance gaps in the change summary.
1. Add/update unittests for behavior changes.
1. Update README.md if the change affects usage, API, or setup.
1. Run `uv run pre-commit run --files <changed-files>`; include new files and
   fix all reported issues before proceeding. Use `make pre-commit` for all
   tracked files.
1. Run full test suite; fix all failures before reporting done.
1. Run a security review of the change using the procedure in
   [`.claude/agents/security-reviewer.md`](.claude/agents/security-reviewer.md).
   This review is mandatory for both Claude Code and Codex. In Claude Code,
   use the `security-reviewer` sub-agent. In Codex or another agent, read the
   file and give its full Markdown body, the change scope, and relevant
   validation results to a dedicated review sub-agent whenever delegation is
   available. Follow the procedure directly only when delegation is
   unavailable, and disclose that fallback in the change summary. The YAML
   front matter configures Claude Code only; it does not select tools or models
   in Codex. All parsed input is attacker-controlled, so any change to parsing,
   regexes, subprocess, temp files, or attachment handling must be reviewed.
   Reproduce and fix every High/Medium finding (with a regression test) before
   reporting done. For documentation-only changes, check that security
   invariants and review requirements remain intact.

## Release

Releases follow git-flow: `master` holds releases, `develop` is the
integration branch, and the version tag carries no prefix (`4.12.0`). The
version is written in one place, `src/mailparser/version.py`, which
`pyproject.toml` reads. Release only from a `develop` whose CI is green:
pushing the tag publishes the wheel to PyPI and the Docker image, and a
version published to PyPI cannot be replaced.

```bash
git checkout develop && git pull origin develop
git flow release start x.y.z
# set __version__ = "x.y.z" in src/mailparser/version.py
git commit -am "bump: update version to x.y.z"
GIT_MERGE_AUTOEDIT=no git flow release finish -n x.y.z
git tag -a x.y.z -m "Release x.y.z" master
git push origin develop master x.y.z
gh release create x.y.z --title x.y.z --generate-notes
```

`git flow release finish -n` merges the release branch into `master` and
back into `develop` and deletes it, without tagging: the tag is made by
hand on the `master` merge commit because the `-m` flag of git-flow 0.4.1
fails on macOS with `the available getopt does not support spaces in options`, and without `-m` it opens an editor. `GIT_MERGE_AUTOEDIT=no`
keeps the merges out of the editor too. When the release ships a security
fix, the release notes also name the GHSA and CVE identifiers, as
`SECURITY.md` promises.
