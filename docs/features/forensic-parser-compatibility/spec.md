# Forensic parser compatibility

Status: implemented, local and hosted checks passed. Baseline: mail-parser 4.18.0, `develop` at
`3f6598233623a309211544a9582fbdfb357de89d`.

Local planning material. Keep the MIME advisory, its fixtures, results and
dependent changes private until coordinated disclosure under
[SECURITY.md](../../../SECURITY.md). Review this directory before publishing
it. This plan authorizes neither a release nor disclosure.

## Goal

An analyst can interpret a message, inspect the original evidence, and
identify incomplete recovery across every supported input route. Keep
the existing permissive handling of damaged and obsolete mail. Limit
changes to the observable differences below. The terms follow the
[glossary](../../../GLOSSARY.md), [recovery rules](../../forensic-recovery.md)
and [repository rules](../../../AGENTS.md).

## Regression contract

1. **Every fix starts with a permanent regression test.** Capture the
   actual failing input and entry point, including relevant octets, line
   endings, header occurrence, MIME nesting and runtime. Use inert,
   synthetic data. When private material must be reduced, prove that the
   replacement still produces the same failure. Retain each distinct
   trigger even when one correction handles several cases.
1. Assert the desired public result. Run this test against the unfixed
   parent and record the failing assertion, command, Python version,
   package path and revision. A setup error is insufficient. Run the
   identical test after the fix and keep it in the suite. For an additive
   API, demonstrate the prior precision loss and the missing capability.
   For a test defect, demonstrate the false pass with a failing assertion
   about which code ran. No permanent xfail, broad skip or weaker oracle.
1. Pair each case with a valid control and an unaffected neighbour.
   Include applicable obsolete syntax, malformed but recoverable input
   and an ambiguous case with no safe selection. Assert recovered values,
   absent values, original evidence and exact relevant diagnostics,
   including the absence of spurious defects on controls.
1. Any additional bug found during implementation follows the same rule.
   Keep the test with its fix. Regression tests must pass independently
   and in the full suite. Record before/after evidence without private
   message contents or credentials.

## Allowed differences

### MIME media types

A syntactically valid comment between MIME tokens leaves the meaning of
the media type unchanged. Compare with the same declaration without that
comment. The declared field still differs. The effective media type,
children, decoded bytes, part roles and attachment order must agree.
Valid comments alone create no defect. Keep the original header, including
folding, in the stored message and the declared view of the MIME tree.

Use one interpretation during feed parsing, recovery, classification and
tree construction. A late display correction cannot restore missing parts.
Keep quoted parameter values, escapes, nested comments, parameter
continuations, octet boundaries and transfer decoding distinct. Never
merge token fragments across an invalid comment. Preserve existing
defaults for absent types and digest children.

For genuinely malformed or ambiguous media types, preserve the original
declaration and safely recoverable text. Record a `MimeHeaderDefect` with
part, occurrence, reason and raw evidence when interpretation fails.
Preserve existing diagnostics, sibling parts and resource budgets.
Never invent a boundary or content from an ambiguous declaration.
For a caller-supplied tree that has already lost structure, preserve the
caller object, report incomplete interpretation and retain the payload
if safe reconstruction cannot be established.

Allowed changes are the corrected classification and its direct effects
on the tree, body grouping, attachments and diagnostics. The previous
`body` could already contain unclassified text. Assert its content and
multiplicity independently of `text_plain` and `text_html`.

### UTF-8 header views

For a valid stored UTF-8 Subject, `get_header()` must decode the same
characters as the decoded Subject for an ordinary unfolded value.
The JSON array in `subject_raw` preserves the stored field values,
including folds and repetition. Keep encoded words literal in raw views.
Do not collapse different code point sequences in original evidence.
The guarantee concerns stored values. The parser cannot reconstruct
formatting already lost before a caller supplied a Message.

Restrict changes to demonstrably lossy header views. Keep malformed
octets distinguishable, retain established diagnostic structures and
unknown charset handling, and preserve the original stored octets.
Respect caller policies and Header objects. Preserve literal name lookup,
first-occurrence address semantics and context-aware decoding. Never
feed changed display text back into address selection or hop attribution.

### Date offset precision

The new helper `mailparser.get_timezone_offset_minutes(mail)`
returns a signed integer or `None` from the first Date interpretation.
A module helper avoids taking over another dynamic header name. Reuse
the selected date's exact minutes before formatting, without parsing a
second time. Keep `timezone`, UTC selection, `convert_mail_date()`, JSON
schemas, CLI and Received calculations unchanged.

| Date zone or condition            | Exact minutes | Existing result |
| --------------------------------- | ------------: | --------------- |
| `+0545`                           |           345 | `+5.8`          |
| `+0530`                           |           330 | `+5.5`          |
| `-0330`                           |          -210 | `-3.5`          |
| `+0000`, `UT`, `GMT`              |             0 | `+0.0`          |
| `EST`                             |          -300 | `-5.0`          |
| `-0000`, unknown-local-zone forms |          null | `+0.0`          |
| No selected Date                  |          null | integer 0       |

Here null means Python `None`. A known offset is still available for
a recovered weekday mismatch. Keep its diagnostic. A missing or
unusable first Date never selects a later occurrence.

### Outlook and verification

Exercise both real converters explicitly when testing parity. Preserve
production backend preference, error behavior, cleanup and timeouts.
Compare selected headers, UTC date and attachment names/count on the
existing fixture. Converter-specific reconstruction can differ.
A skipped integration test provides no evidence of parity.

The two real converters exposed two further failures during [05](issues/05-outlook-parity.md).
These are the only exceptions to the original Outlook compatibility target.

- A nonzero Perl exit previously returned an empty temporary EML. Discard
  failed output and raise the existing `MailParserOSError` with the exit code.
- Correct spaces inserted at folds between RFC 2047 encoded words only
  when both independent sources agree on the decoded Subject and the
  discrepancy consists exactly of those spaces. Preserve conflicts.

On the tested versions the five named source attachments must match.
Perl's sixth attachment is a reconstructed, unnamed inline RTF alternative.
Require that shape on the reference fixture. Retain all six in the parser.

## Acceptance and compatibility

- Reuse `tests/test_corpus_regression.py` and
  `tests/fixtures/corpus_expected.json` (69 baseline cases). Compare parent
  and candidate on identical inputs and runtimes. Retain the existing
  handling of nondeterministic filenames, unordered sets and runtime
  differences. Never regenerate expected fingerprints blindly.
- Compare affected raw and decoded views, full/partial JSON, MIME tree,
  CLI and attachment bytes separately. Check decoded attachment bytes
  against files written in an isolated directory. Inspect stored headers
  and payloads before and after lazy reads and repeated parsing.
  `message_as_string` is reconstructed text. Use the original input
  bytes for byte comparisons.
- Record every intentional difference by fixture, route, field, old and
  new result, justification and regression test. A changed hash alone
  cannot justify updating expectations. Require zero unexplained changes,
  missing fixtures, new unexpected skips, failures or weakened assertions.
- Preserve [bounded recovery](../../adr/0001-bounded-forensic-recovery.md),
  the [flat tree](../../adr/0002-mime-tree-as-flat-parent-indexed-list.md),
  iterative traversal, unit isolation, trust checks and attachment path
  protections. Use deterministic work counters where available. During
  parsing never execute attachments, fetch resources, interpret message
  content as XML or expand archives.
- Each change must follow the [repository workflow](../../../AGENTS.md#workflow),
  including focused tests, the full suite, relevant documentation,
  pre-commit and dedicated security review. Record CI results by exact
  revision and runtime. A missing check stays open. No test suite proves
  the absence of every possible regression.
- Keep fixes independently reviewable. The combined verification covers
  the entire plan. An urgent private fix can be evaluated separately
  against the same applicable criteria without waiting for unrelated work.

## Standards

Check applicable updates and verified errata again when implementing.
Apply [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322.html) §§2.2, 3.2–3.6,
4 and 5, including obsolete receiver syntax and preservation of evidence.
Use [RFC 2045](https://www.rfc-editor.org/rfc/rfc2045.html) §§1, 5–7 and
[erratum 2586](https://www.rfc-editor.org/errata/eid2586),
[RFC 2046](https://www.rfc-editor.org/rfc/rfc2046.html) §§5.1–5.2,
[RFC 2183](https://www.rfc-editor.org/rfc/rfc2183.html) §2 and
[RFC 2231](https://www.rfc-editor.org/rfc/rfc2231.html) §§3–4 for MIME.
For header views check [RFC 6532](https://www.rfc-editor.org/rfc/rfc6532.html) §3,
[RFC 2047](https://www.rfc-editor.org/rfc/rfc2047.html) §§5–6,
[RFC 6854](https://www.rfc-editor.org/rfc/rfc6854.html) §2 and
[RFC 5321](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.4) §4.4.
For dates include [erratum 6639](https://www.rfc-editor.org/errata/eid6639).
The public API shape, diagnostics and Outlook parity rules are project
requirements.

## Work items

Model and thinking settings are recommendations for implementation.

| Ticket                                                        | Depends on | Model         | Thinking |
| ------------------------------------------------------------- | ---------- | ------------- | -------- |
| [01 Preserve the baseline](issues/01-baseline.md)             | None       | gpt-6.2-sol   | high     |
| [02 Interpret MIME media types](issues/02-media-types.md)     | 01         | gpt-6.3-astra | xhigh    |
| [03 Preserve UTF-8 headers](issues/03-header-views.md)        | 01         | gpt-6.3-astra | high     |
| [04 Expose exact date offsets](issues/04-date-offset.md)      | 01         | gpt-6.2-sol   | high     |
| [05 Verify Outlook parity](issues/05-outlook-parity.md)       | None       | gpt-6.2-sol   | medium   |
| [06 Verify supported runtimes](issues/06-runtime-coverage.md) | 05         | gpt-6.2-sol   | high     |
| [07 Review combined results](issues/07-acceptance.md)         | 01–06      | gpt-6.3-astra | xhigh    |
