# Forensic recovery rules

This document holds the complete rules mail-parser applies to malformed
input: what is recovered, what stays evidence, and which defect each case
records. The [README](../README.md#forensic-recovery) gives the short form of
every section below; nothing here changes what the README says, it only
adds the detail.

Two principles apply everywhere:

- A defect is a parsing anomaly, an inconsistent value, or a recovery or
  ambiguity diagnostic. It does not by itself establish malicious intent or
  an RFC violation, and `has_defects=False` only means the implemented
  checks found no anomalies, not that the email passed a complete RFC
  validation.
- Compare recovered values with `mail.message`, the `*_raw` header views
  and the evidence recorded on the diagnostic. Some diagnostic excerpts
  have size limits. Keep the original file for byte comparisons.
  `recovered=True` describes recovery and makes no claim of validity.

## Addresses

Address properties such as `from_`, `to` and `reply_to` return a list of
`(display_name, address)` tuples. Mailbox selection respects quoted strings,
escapes, nested comments, groups and folding whitespace.

### Selection rules

- A complete, unambiguous angle-address (`<...>`) takes precedence over its
  display name. RFC 5322 permits whitespace around the mailbox inside the
  brackets.
- Addresses inside comments or quoted display names are never mailbox
  candidates.
- Ambiguous or incomplete items are omitted from the address tuples; their
  raw evidence and any structurally identified candidates stay in
  `address_header_defects`. Valid neighbouring items are parsed
  independently. An empty address list does not establish that the header
  contained no addresses: inspect the diagnostics before filtering or
  attributing.
- `structural-recovery` means the standard library's interpretation could
  not be used; it is not by itself proof of an RFC violation.
- This recovery policy is not a full RFC validator and no guarantee of how
  every mail client displays malformed mail. The complete header values stay
  available through `from_raw`, `to_raw` and the like; literal wire headers
  whose names collide with computed metadata stay in `headers` and
  `message.get_all(...)`.

### Internationalized addresses

Internationalized local parts and domains are accepted under
[RFC 6532 section 3.2](https://www.rfc-editor.org/rfc/rfc6532.html#section-3.2):
`José <josé@example.com>`, `user@exämple.com` and `山田 <yamada@例え.jp>`
parse without address defects. UTF-8 atoms are supported alongside quoted
local parts, comments, groups and obsolete source routes. Unicode alone is
not an anomaly; ASCII delimiters and ambiguity checks still apply.

Code points are preserved: parsing applies no NFC/NFKC normalization, no
IDNA conversion, and does not trim non-ASCII characters that resemble
whitespace, so different inputs are never silently equated. Malformed UTF-8
does not become a different valid address by dropping bytes: it produces
`invalid-utf8` evidence, and undecodable bytes appear in the diagnostic
`raw` as escaped surrogate code points (`\udcff` is the byte `FF`). A lone
surrogate that stands for no byte, which a `str` given to
`parse_from_string()` can carry in any header or in the body, is evidence
rather than a failure of the parse: `invalid-utf8` in an address header, a
`HeaderDecodeDefect` or `MimeHeaderDefect` in other headers, a
`CharsetDecodeDefect` in the body, on every supported Python. Valid
neighbouring mailboxes remain available.

### The diagnostic entries

Each entry of `address_header_defects` contains `header`, the zero-based
`occurrence`, the original `raw` list item, `reason`, `recovered` and
`candidates` (display-name/address dictionaries). The list is included in
`mail`, `mail_partial` and their JSON output when nonempty, sets
`has_defects` and adds the `AddressHeaderDefect` category. Diagnostics are
computed once per parse and cover repeated header occurrences; the address
properties keep their first-occurrence semantics.

### Encoded words in display names

Display names decode RFC 2047 encoded words only where the header grammar
permits them: an unquoted `=?utf-8?Q?Alice?=` becomes `Alice`, the same text
inside a quoted display name stays literal. Decoded punctuation cannot
introduce another mailbox, and decoding happens only once.

- A recoverable encoded word longer than 75 characters stays readable and
  records `overlong-encoded-word`.
- A word that cannot be decoded, because its base64 is malformed, its charset
  is unknown or ill-formed, or its octets are not valid in that charset,
  stays literal and records `invalid-encoded-word`, as RFC 2047 section 6.2
  requires; the mailbox and its neighbours are unaffected.
- A `B` word whose payload holds characters outside the base64 alphabet
  (RFC 2045 section 6.8), has padding anywhere but at the end, or leaves a
  single data character is not decoded: `base64.b64decode` would silently
  drop the offending characters. It stays literal in display names, comments
  and unstructured headers such as `Subject`, and is reported as
  `invalid-encoded-word` in `address_header_defects` or
  `header_decoding_defects`.
- An empty encoded-text (`=?utf-8?b?==?=`, `=?utf-8?q??=`) is no encoded word
  (RFC 2047 section 2): `Pay=?utf-8?b?==?=Pal` stays literal and is reported
  instead of reading as `PayPal`.
- Whitespace inside the encoded-text (`=?utf-8?b?QU JD?=`) makes the token no
  encoded word (RFC 2047 sections 2 and 6.2): it stays literal and is
  reported as `invalid-encoded-word`, because the standard library would
  read it as `ABC`.
- A word glued to adjacent text (`Pay=?utf-8?b?UGF5?=Pal`) breaks RFC 2047
  section 5: display names keep it literal, unstructured headers decode it
  as before, and both report `undelimited-encoded-word`.
- A word that decodes to a control character other than TAB
  (`=?utf-8?b?AAAAAA==?=`) stays literal in display names, so the structural
  parser never receives it, is decoded in unstructured headers, and is
  reported as `control-characters-in-encoded-word` in both.
- A complete encoded word inside a quoted display name
  (`"=?utf-8?q?PayPal_Billing?=" <x@evil.example>`) must not be there
  (RFC 2047 section 5 (3)) and a reader need not decode it (section 6.2):
  the name stays literal, `from_` is unchanged, and the entry records
  `encoded-word-in-quoted-string`. Comments may hold encoded words (section
  5 (2)) and are not reported.

The unstructured path (`Subject` and the other non-address headers) records
one entry per reason and header occurrence, with the first offending span as
`raw`.

### Charset names

A charset name is looked up only when it is well formed (RFC 2978 section
2.3: 1 to 40 of ASCII letters, digits and `` !#$%&'+-^_`{}~ ``, the syntax
RFC 2047 section 2 and RFC 2231 section 4 use too). Python's codec lookup
folds every other character into `_`, so `utf-8é` would read as `utf-8`, and
newer Python releases warn about such names, then refuse them. An ill-formed
name is treated as a charset that names no codec, on every Python: an
encoded word stays literal and is reported as `invalid-encoded-word` (detail
`invalid-charset-name`, where a well-formed unknown name reports
`LookupError`), a body is decoded as UTF-8 as for an unknown charset and the
part reports `invalid-charset-parameter`, and an RFC 2231 filename or
boundary is recovered as text with `invalid-filename-charset` or
`invalid-boundary-parameter` on that part.

`punycode` (RFC 3492, every alias) is a label encoding, not a message
charset, and its decoder is quadratic in the length of the text. It is
treated the same way in every position: the encoded word stays literal and
is reported as `invalid-encoded-word` (detail `punycode-charset` in an
unstructured header), the body is decoded as UTF-8 with
`invalid-charset-parameter`, and an RFC 2231 filename or boundary is read as
Latin-1 text with its usual defect.

## Received trace

`Received` clause boundaries and the timestamp separator respect comments,
quoted strings, domain literals and angle addresses. Ambiguous delimiters
keep the original field in `received[*]["raw"]` and produce
`received_header_defects` entries with `reason`, `raw`, `recovered`, `header`
and zero-based `occurrence`. They set `has_defects`, add the
`ReceivedHeaderDefect` category and appear in full and partial JSON output.

- An ambiguous trusted hop stops sender-IP attribution; older headers cannot
  supply a replacement IP.
- Balanced, unrecognized obsolete trace syntax stays raw without being
  declared invalid solely because it is obsolete.
- Envelope annotations (`envelope-from` and `envelope-sender`) are scanned
  without regex backtracking, preserving quoted delimiters, comments, domain
  literals and obsolete routes. Nested or unterminated envelope paths are not
  selected as addresses: `nested-envelope-address` or
  `unclosed-envelope-address` keep the complete original field, folding
  included, while the other clauses remain available. For these two reasons
  `recovered` says whether a later complete path was recovered from the
  affected clause after the outer path closes.
- Markers use ASCII case equivalence only; Unicode lookalikes stay literal.
- Repeated reasons are aggregated per header, so the raw evidence is not
  duplicated for every malformed fragment.
- The annotations are lexical extractions, not SMTP mailbox validation; the
  valid null sender `<>` gives an absent envelope value.

## Dates

Impossible calendar dates, clock components and numeric timezone minutes do
not normalize silently into different timestamps: they give `None` and set
`has_defects`. A mismatched weekday keeps the numerical calendar date and
records the inconsistency. `date_header_defects` covers every `Date`,
`Resent-Date` and parsed `Received` timestamp, with `reason`, `raw`,
`recovered`, the selected ISO `value` (or `None`), `header` and zero-based
`occurrence`; it appears in full and partial JSON output under the
`DateHeaderDefect` category.

Valid obsolete comments, short years and alphabetic zones remain supported.
Leap seconds map to the next representable Python datetime, and the raw field
keeps `:60`. The historical UTC representation of `-0000` and of unknown
alphabetic zones does not establish the sender's local timezone. Dates
outside Python's datetime range record `date-out-of-range`.

`mailparser.get_timezone_offset_minutes(mail)` returns signed minutes
from the first Date. A recoverable weekday mismatch keeps its offset.
An absent or unusable first Date, `-0000` or an unknown local zone gives
`None`. A known zero offset gives `0`. The legacy `mail.timezone` string
rounds to one decimal hour. Keep that field for compatibility and use
the helper when reconstructing the local time.

## Text, charsets and payloads

### Attachment migration from 4.19.0

The same message can produce different files, body text and JSON after
upgrading. These changes also affect the CLI.

| Input                                                            | Previous result                                 | New result                                                                 |
| ---------------------------------------------------------------- | ----------------------------------------------- | -------------------------------------------------------------------------- |
| Unnamed binary leaf without Content-ID or disposition            | Decoded into `text_not_managed` and `body`      | Extracted as `part-N.bin`. A spurious charset defect may disappear.        |
| Other text body subtype such as `text/calendar`                  | Body text                                       | Same body text plus the transfer-decoded bytes in `part-N.txt`             |
| Unnamed explicit binary attachment without Content-ID            | Random `.txt` name                              | `part-N.bin`                                                               |
| Named inline multipart or named embedded message                 | Children only                                   | Container file as well as the children                                     |
| Attached multipart                                               | Concatenated children                           | Complete MIME entity, changing the file bytes and hash                     |
| Unnamed plain text with unknown disposition or transfer encoding | Body text                                       | File only, retaining the encoded bytes for an unknown encoding             |
| Duplicate disposition fields                                     | First field used without a duplicate diagnostic | First field controls presentation, with a file view and `MimeHeaderDefect` |

`N` is the zero-based MIME tree index. Follow each node's `attachment`
index for the current parse. An additional file can shift later attachment
positions. Include the parser version when comparing results across runs.
Retain the source email for byte comparisons. A `message/rfc822` file still
contains just the enclosed message.

Save each message in its own directory. If a generated `part-2.bin` and a
declared `part-2.bin` collide, the declared file keeps its name and the
generated file becomes `part-2_1.bin` when that name is free. The parsed
list still shows both requested names in MIME order. Disk names may also
change under the platform's filename rules.

### Inline text

A named `text/plain` or `text/html` part with an explicit
`Content-Disposition: inline` appears both in the corresponding text
collection and in `attachments`; the attachment keeps its filename, metadata
and payload bytes. This additional body view is excluded for binary content,
explicit attachments and named inline parts inside an attached MIME
container. HTML is returned as text: it is neither rendered nor are its
referenced resources fetched.

### Other text body parts

A `text/*` leaf that would appear only in `text_not_managed` also gets an
attachment. For example, an unnamed `text/calendar` at MIME tree index 2
has a file named `part-2.txt`. The tree keeps `filename=None` and links to the
file through `attachment`. A nonempty body has both roles. The generated
extension is fixed regardless of the subtype supplied by the sender.

This is a forensic extraction policy. The file preserves the transfer-decoded
bytes even if the body needs charset recovery. An empty file is still
extractable. A caller-built `Message` with an unset leaf payload yields
an empty file when eligible for extraction. The original payload stays unset.
A repeated disposition adds a diagnostic and a file view while the first
field still determines presentation. An unnamed inline CSV therefore keeps
both its text and its file even if a later disposition says `attachment`.

A missing subtype (`text/`) keeps its `MimeHeaderDefect`.
A valid unknown transfer encoding still yields only an opaque file.

### Body charsets

Body decoding tries the declared charset against the original bytes. When
that fails, UTF-8 recovery keeps mislabeled readable text available and
records a `CharsetDecodeDefect` with the part index, the charset and the
recovery outcome. If UTF-8 fails too, the text view uses replacement
characters and reports that loss; the original bytes remain available in the
MIME part and in any attachment. Recovery sets `has_defects` even when the
recovered text is readable.

### Surrogates and payloads

Surrogates are not UTF-8 (RFC 3629 section 3). A `str` given to
`parse_from_string()` can hold them, and a message parsed from bytes carries
every octet that is not UTF-8 as a surrogate escape. When one reaches an
attachment payload, `payload` is made encodable and the part reports
`PayloadEncodingDefect` (part index, number of surrogates; the original bytes
remain in the MIME part):

- A base64 payload gets U+FFFD, which is outside the base64 alphabet, so
  decoding `payload` gives the same bytes `write_attachments()` writes.
- An attached container whose flattened text holds octets that are not UTF-8
  is published as a binary attachment, the base64 of those octets (`binary`
  true, `content_transfer_encoding` `base64`). The saved file preserves
  the octets of that serialization.
- Only a surrogate that stands for no octet, which a `str` can carry, is
  shown as `\uXXXX` escape text. The original octets remain in `mail.message`
  and `mail.message_as_string`.

### UUEncode recovery

The first block supplies the ordinary body or attachment. After its closing
line, a separate `begin` with an octal mode and a filename starts a candidate.
Recovery checks the length and alphabet of each data line, up to 45 decoded
bytes per line, and verifies padding by re-encoding. A zero-length line
(space or backtick) followed by `end` completes the candidate. Missing or
ambiguous boundaries on the first block leave the evidence in the source.
The original MIME part always remains available through `mail.message`.

Each complete additional file appears in `mail.attachments` as a binary
`application/octet-stream` entry. Its `source_part` points to the original
MIME part. That part lists the additional attachment positions under
`recovered_attachments`, even when the primary block supplies body text.
The primary `attachment` index and decoded `size` describe the MIME leaf.
A named inline leaf is scanned once. Treat block filenames as untrusted
and use `write_attachments()` for basename checks and collision handling.
The mode in the block has no effect on filesystem permissions.

Each affected part has one `payload_encoding_defects` entry. The reason is
`uuencode-multiple-blocks` for multiple recognized starts or
`uuencode-framing` for other framing defects. `blocks_found` counts starts
including the first, even if a block is incomplete. `blocks_recovered`
counts only additional files. `recovered` is true if at least one such file
was recovered. Check both counts for partial recovery.

`residual_text` contains an excerpt of the remaining text in source order,
including unrecognized or rejected blocks. The excerpt is limited to 4,096
source characters per part before escaping. `truncated` indicates a cut.
The parser recovers at most 256 additional files and 8 MiB of additional
decoded bytes across the message. A block over budget stays in the source
and the part reports `ResourceLimitDefect` with `uuencode-recovery-limit`.
Later parts can use any remaining budget.

### Headers are written as stored

`mail.message_as_string` and the flattened text of an attached container
write every header as the message stores it (RFC 5322 section 2.2.3: a line
break before white space is a fold; the other breaks of `str.splitlines()`,
such as a form feed or U+2028, are text). A header with non-ASCII text is not
re-encoded as `=?utf-8?q?...?=` or `=?unknown-8bit?q?...?=` (RFC 2047 section
5 allows encoded words only in text a writer generates), so a message parsed
from bytes keeps its octets as surrogate escapes there, and an attached
message whose header holds 8-bit octets is published as a binary attachment
with a `PayloadEncodingDefect`. Re-encoding the value took time quadratic in
its length. An ASCII header is written as before, and folded as before when
the line length is limited.

### Text the email package rewrites

A text part (7bit, 8bit or quoted-printable, attachment or body) whose `str`
holds a non-ASCII character (`price 100€`, `café`), or a surrogate that
stands for no octet, cannot be encoded back to octets by the email package.
It then encodes the whole text with `raw-unicode-escape`: a code point from
U+0080 to U+00FF (`é`) becomes one Latin-1 octet, any other (`€`, `\ud800`,
and an octet escape such as `\udce9` too) becomes the ASCII characters of its
escape (`\uXXXX`, or `\UXXXXXXXX` above U+FFFF). That value is kept, so it is
the same on every Python version, and the part reports
`PayloadEncodingDefect` with the number of code points above U+007F that are
not octets of the wire, how many become a Latin-1 octet and how many become
escape text. An attachment stays `binary` true: its `payload` is the base64
of the escaped text and `write_attachments()` writes that text, so its hash
differs from the one of the same message parsed from bytes, which gives the
wire octets and no defect. A `str` that is ASCII, or ASCII and octet escapes,
is not reported: its escapes encode back to the wire octets.

### Header decoding

The dynamic `*_raw` JSON arrays retain stored field order, folding,
encoded words and Unicode spelling. A byte that cannot be read as UTF-8
is shown as a literal `\xNN` escape. Use the original input to distinguish
such an escape from the same characters written as text. The dedicated
`received_raw` property keeps its policy-based trace representation.
For standard email policies `get_header()` uses the stored value when
policy conversion replaces escaped octets. Custom policies still control
their fetched values.

Header decoding is strict. An unknown charset, an invalid byte sequence or a
non-Unicode scalar leaves the complete original header value literal instead
of dropping bytes or mixing a decoded prefix with the original. A
`HeaderDecodeDefect` sets `has_defects`; `mail.header_decoding_defects`
contains `reason`, `raw`, `header`, zero-based `occurrence`, zero-based MIME
`part` and `recovered`, where `recovered=True` means the literal evidence is
available, not that decoding succeeded. This also covers the non-address
headers of nested parts; address display names keep their context-aware
diagnostics. Raw Unicode text remains readable alongside encoded words;
decoding leaves literal spans intact and removes only ASCII folding
whitespace between adjacent encoded words. The optional RFC 2231 language
suffix, such as `UTF-8*en`, is separated from the charset before decoding.

Raw UTF-8 filenames and MIME metadata remain readable without changing the
original headers or payload. Invalid metadata bytes produce `MimeHeaderDefect`
with escaped raw evidence, the header occurrence and the MIME part index. A
charset decoder that produces a non-Unicode scalar also triggers recovery:
names keep their literal encoded form and text keeps a safe byte-derived
view, so JSON and CLI output stay encodable as UTF-8. Malformed encoded
attachment names remain literal with `MimeHeaderDefect`.

## MIME parameters and boundaries

### Media types

The effective media type ignores comments between tokens (RFC 2045
sections 1 and 5.1). This applies when the parser builds the MIME tree
and when it classifies a leaf. The original declaration remains in
`mail.message` and the tree's `content_type_raw` view. Parentheses inside
quoted parameter values are literal. A comment alone causes no defect.

The first Content-Type controls interpretation. A repeated declaration
or an invalid media type produces a `MimeHeaderDefect` with the part,
field occurrence and declaration. The parser never joins separate token
fragments to make a type or boundary. If a comment splits a token in
a continued parameter, the other sections cannot form a safe value
by themselves. The declaration remains available for inspection.
If a caller supplies a message
whose parser already left a container unsplit, the original payload
remains available and the incomplete structure is reported.

### Transfer encoding

The first `Content-Transfer-Encoding` field determines how the parser
decodes the part. Folding whitespace and comments around the mechanism
have no effect on decoding (RFC 2045 sections 1 and 6.1). Comments can
nest and contain escaped parentheses. The parser never joins fragments
across comments. The original declaration stays in `mail.message`.

A complete first token followed by extra text, such as `base64;`, is
used for recovery. A missing mechanism leaves the payload undecoded.
Malformed syntax produces `invalid-transfer-encoding`. Each later field
produces `duplicate-transfer-encoding` and keeps any syntax diagnostic.
Both are reported as `MimeHeaderDefect` with the MIME part, zero-based
field occurrence and raw value. A syntactically valid but unknown token
still leaves the payload undecoded without a syntax defect.

The declared charset applies after transfer decoding. The CLI hashes
the same bytes that `write_attachments()` writes, including when a
container declares a forbidden encoding and is recovered as text.

### RFC 2231 parameters

A malformed RFC 2231 parameter does not stop the parse, whatever Python's
`email` package does with it:

- A multipart boundary whose charset refuses the octets
  (`boundary*=undefined''%41%42`) is read as the package reads a value with
  an unknown charset, the percent-decoded octets as Latin-1 (`AB`), so its
  parts are still found.
- A parameter with numbered and unnumbered sections
  (`filename*0=report; filename*=utf-8''evil.exe; filename*1=.pdf`), or with
  a section given twice (`filename*0=b.exe; filename*0=a`), is read on every
  Python as the current releases read it: an unnumbered section is section
  0, or is dropped when section 0 exists (`report.pdf`), and equal sections
  keep the order of the header (`b.exea`).
- A section number too long to be a number leaves that parameter under its
  literal name.

The other parameters of the header are read as usual. Each case is a
`MimeHeaderDefect` of that MIME part with the value as evidence:
`invalid-boundary-parameter` or `invalid-parameter-continuation`.

### Boundaries

- A multipart whose boundary is empty (`boundary=""`, `boundary*=utf-8''`, a
  value of only white space) is still read with the delimiters `--` and
  `----`, and its header is kept as received. RFC 2046 section 5.1.1 requires
  a boundary of 1 to 70 characters, so the part reports
  `invalid-boundary-parameter: empty` with the raw parameter value.
- A multipart that a caller built with the `email` package
  (`MailParser(message)`) holding sub-parts but no boundary parameter at all
  is written the same way on every read (`--` and `----`, the message of the
  caller is not changed) and reports `invalid-boundary-parameter: missing`.
- A boundary outside the grammar of that section (characters other than
  `bchars`, that is digits, letters, `'()+_,-./:=?` and space; more than 70
  characters; a trailing space) is reported as one
  `invalid-boundary-parameter` defect that names every violated rule, in
  that order, and quotes the declared value once in `raw=`, on both
  `parse_from_string` and `parse_from_bytes`. Both entry points split such a
  message in the same places, a non-ASCII boundary included: the parser reads
  the boundary as the body lines hold it. Other parsers may not, so a message
  with this defect must not be assumed to show the same attachments in every
  parser.
- A percent-encoded RFC 2231 boundary (`boundary*=utf-8''B%C3%A9`) is split
  alike too: the bytes path matches its percent-decoded octets against the
  body lines, and `mime_tree` still reports the declared value.
- A nested multipart whose boundary equals the boundary of an enclosing part,
  or that part's boundary followed by `--`, reports
  `invalid-boundary-parameter: matches the delimiter of part N; raw=...` on
  the inner part (RFC 2046 section 5.1.1). The enclosing part ends at the
  first delimiter of the inner one and the rest of the message lands in its
  epilogue (`StartBoundaryNotFoundDefect`). An inner boundary equal to the
  outer one is recovered from the epilogue. With the `--` suffix, the
  sub-parts of the inner part (delimited by `--B--` lines and closed by
  `--B----`) are read from the epilogue of the enclosing part named in the
  defect, up to the inner close (or the end when it is missing), and listed
  in `mime_tree` as recovered entries whose parent is the inner part; what
  follows the inner close stays the epilogue of that part.
  `mail.message.epilogue` is never rewritten and the defects stay.

### Epilogue recovery

An ordinary epilogue stays in `mail.message.epilogue` and raises no defect
under [RFC 2046 section 5.1.1](https://www.rfc-editor.org/rfc/rfc2046.html#section-5.1.1).
The parser checks the root multipart's epilogue for a possible MIME
continuation using complete lines matching the declared boundary and a
header block with an explicit MIME field. It recovers complete entities
into the usual text and attachment outputs and identifies their nodes
with `mime_tree[i]["recovered"]`. The root gets a `MimeEpilogueDefect` in
the `mime-epilogue` group, including the number of entities recovered and
whether recovery was incomplete. The diagnostic describes the parser's
interpretation of the epilogue. Its original text is still available.

Existing collision recovery has precedence when it accounts for the same
epilogue. `StartBoundaryNotFoundDefect` gates the legacy fallback for
boundary collisions and empty boundaries.
An unexpected exception during recovery is a `ParserErrorDefect`
(`epilogue-recovery`).

The continuation scan is linear in the epilogue length. Rebuilding the
selected entities is limited to 8 Mi characters of work, including repeated
parent header reads, 4,096 new MIME nodes and 32 nested levels per entity.
At the limit the parser keeps the parts
already recovered, preserves the epilogue, and records `ResourceLimitDefect`
with reason `epilogue-recovery-limit` on the root.

## Resource limits for container representations

An attached `multipart/*` is serialized as one MIME entity, including its
headers, delimiters, preamble and epilogue (RFC 2046 section 5.1.1).
An attached `message/rfc822` exports the enclosed message only (section
5.2.1). Serialization can change line endings or re-encode child content.
Hashes describe the exported files. Retain the source for wire-level analysis.

Attached multipart containers and forwarded messages can repeat the same
descendant payloads many times. Their optional textual representations share
a per-message serialization budget. Preflight estimates reject expensive
subtrees before copying; actual generator visits and writes to all internal
text and byte buffers are also charged, failed charset fallbacks included.

- The character-work budget is 32 times the original tree's estimated size,
  with a floor of 1 Mi characters and a ceiling of 32 Mi characters. The
  estimate includes raw header and payload lengths and 256 characters of
  overhead per part.
- The node-visit budget is 16 times the number of MIME parts, with a floor of
  1,024 and a ceiling of 100,000.
- These are work units, not an input-size limit or an exact process-memory
  allowance.

When a representation cannot fit, it is omitted entirely from `attachments`;
no empty or truncated file is invented. `ResourceLimitDefect` sets
`has_defects`, and `mail.resource_limit_defects` records `reason`
(`container-serialization-limit`), the MIME `part`, `filename` and
`recovered=False`. Child attachments and neighbouring body parts continue to
be recovered under the existing disposition rules. The original container
remains accessible at `list(mail.message.walk())[defect["part"]]` for
ordinary MIME-tree parts; recovered epilogue parts have indices after that
original tree and remain traceable to the original epilogue text. Neither a
resource limit nor a recovery diagnostic establishes malicious intent or
invalid MIME syntax.

The budget applies during parsing to container copies, not to input
ingestion, individual leaf payloads, or an explicit later
`message_as_string` request. Applications processing untrusted mail should
still bound input size and isolate workers according to their own resource
constraints.

`message_as_string` raises `MailParserRecursionError` when the message is
nested too deeply to flatten. Flattening needs more stack per MIME nesting
level than parsing, so this can happen for a message that parsed without
error: with the default interpreter recursion limit, at roughly 250 levels.
Deep nesting is not a MIME syntax violation and sets no defect.
`mail.message` and `mail.mime_tree` still expose the original tree.

## Defect collection

During parsing, mail-parser collects Python `email` defects from the MIME
tree and adds its own address, trace, date, charset and MIME-metadata
diagnostics. `mail.has_defects` becomes `True`, `mail.defects_categories`
holds the category names, and `mail.defects` holds a list of dictionaries
mapping a content type (for example `multipart/mixed`) or a diagnostic group
(`address-headers`, `received-headers`, `date-headers`, `header-decoding`,
`mime-headers`, `mime-epilogue`, `mime-resources`, `parser-errors`) to lists of textual
descriptions.

UUEncode framing defects also populate `mail.payload_encoding_defects`.
Other `PayloadEncodingDefect` entries, `CharsetDecodeDefect`,
`MimeHeaderDefect` and the
collected standard-library defects have textual entries in `mail.defects`
without dedicated structured properties. The standard-library categories are
described in
[Python's defect reference](https://docs.python.org/3/library/email.errors.html);
this is not a guarantee that every defect Python can detect is collected
(for example, transfer-decoding defects added after the MIME-tree collection
may remain only in a part's `defects`).

Full and partial output always include `has_defects`; when defects exist they
include `defects` and `defects_categories`, with the structured header
diagnostics included when nonempty (JSON represents the category set as a
list). The structured properties always exist and are empty lists when there
is nothing to report. Original evidence remains accessible through header
properties such as `mail.from_raw`, `mail.message`, and the individual MIME
parts.

## Unexpected failures inside one unit

A failure confined to one unit of the message does not stop the parse. When
an unexpected exception is raised while reading one address header
occurrence, one `Date` or `Resent-Date` occurrence, one `Received` header (or
the date of one hop), one header value to decode, one MIME part (in the first
walk that looks for defects or in the one that reads it), or the recovery of
a part hidden in the epilogue, that unit is absent from the result, its
neighbours are parsed as usual, and a `ParserErrorDefect` is recorded in
`mail.parser_error_defects`:

- an address header gives `[]`;
- the first `Date` gives `mail.date` of `None` and a `timezone` of 0;
- a `Received` header, or a hop whose date failed, is kept as its raw text
  only;
- a header value is kept as written;
- a MIME part gives no attachment and no text but keeps its entry in
  `mail.mime_tree` (when the entry itself cannot be built, a minimal one: the
  index, the parent, the Content-Type as written and the defects; the failure
  is recorded once if `parse()` did not already report it, and `mail`,
  `mail_json` and the partial forms carry it from then on);
- a failed epilogue recovery adds no part (part `0`, the root, owns the
  epilogue).

Each entry has `reason` (`unexpected-parser-error`), `unit`
(`address-header`, `date-header`, `received-header`, `header-decoding`,
`mime-part` or `epilogue-recovery`), `header`, `occurrence` and `part` (`None`
when they do not apply), `raw` (the wire text, at most 1024 characters, with
`truncated` stating a cut; for a MIME part its Content-Type and its
Content-Disposition, where the filename is, each cut at 511 characters after
escaping, with `truncated` true), `recovered` (always `False`), `exception`
(the class name) and `detail` (at most 200 characters). The traceback is
logged.

`MailParserError`, `RecursionError` and `MemoryError` are never turned into a
defect: a hidden part nested too deep for the stack ends the parse with
`MailParserRecursionError`, as any message nested too deep does, whether it
is parsed by `parse_from_*`, by `MailParser(message)` or by a direct
`parse()`.

The entry is a parser bug, not a property of the message. See
[When the parser reports its own failure](../README.md#when-the-parser-reports-its-own-failure)
in the README for what to do with it.
