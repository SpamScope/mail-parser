# 04 Expose exact UTC offsets without changing legacy output

- Type: enhancement
- Status: done
- Blocked by: [01](01-baseline.md)
- Model: `gpt-6.2-sol`
- Thinking: `high`

## What to build

Implement the [date offset contract](../spec.md#date-offset-precision)
in `dates.py`, the parser's date state and the package exports.
Expose `mailparser.get_timezone_offset_minutes(mail)` for a MailParser
instance. Document signed minutes and the unknown-offset result.

## Regression tests first

- [x] Apply the [regression contract](../spec.md#regression-contract).
  Preserve `Thu, 1 Oct 2026 12:00:00 +0545` as a regression.
  Assert UTC `2026-10-01T06:15:00+00:00`, legacy `+5.8` and exact
  integer 345. Demonstrate that reconstructing minutes from the legacy
  field gives 348. Pair it with `+0530` and a negative offset.
- [x] Parameterize every row in the spec. Verify known zero and
  unknown local offsets remain distinguishable.

## Acceptance

- [x] Carry exact minutes from the selected first Date. Keep raw tokens
  and existing UTC, timezone and diagnostic behavior for every case.
- [x] Test absent, invalid, repeated and obsolete dates, unknown zones,
  weekday mismatch, leap second, out-of-range date and parser reuse.
  A subsequent Date, Resent-Date or Received must never supply the
  selected offset. No stale state after a failed or empty parse.
- [x] Keep `convert_mail_date()`, full/partial JSON, CLI, dynamic headers
  and hop delays unchanged. Add usage and compatibility documentation.

## Verification

Run the new cases and
`uv run pytest tests/test_date_recovery.py tests/test_received_corpus.py tests/test_corpus_regression.py`.
Compare the [public outputs](../spec.md#acceptance-and-compatibility).

## Local evidence

- On Python 3.13.2 with `PYTHONPATH=$BASE/src`,
  `.venv/bin/python -m pytest -o addopts= -q tests/test_date_recovery.py --tb=short`
  imported `$BASE/src/mailparser/__init__.py`
  from parent `57b351234d15ea3660245f32a822f2b1891d41dc`.
  The new checks yielded 32 failures and 28 passes. For `+0545`,
  `test_exact_offset_minutes` confirmed UTC at 06:15 and 348 minutes
  from the rounded `+5.8`. Reading the exact minutes then raised
  `AttributeError: module 'mailparser' has no attribute 'get_timezone_offset_minutes'`.
- With `PYTHONPATH=src` the same command imported the working tree's
  `src/mailparser/__init__.py` and passed all 60 cases. The exact
  result was 345. The date scanner work counter covered the parse and
  the helper read together. All 156 tests in the three files above
  passed locally on Python 3.9.25, 3.10.22, 3.11.11, 3.12.16,
  3.13.2, 3.13.18, 3.14.8 and 3.15.3.
- A separate parent comparison used 21 date cases across bytes, files,
  binary streams, strings and text streams, with a second parse and
  `--stdin --json` on each input. Stored headers and payloads, decoded
  headers, dynamic names, UTC, the converter, both JSON views, CLI JSON,
  MIME trees, diagnostics, reconstructed text and hop delays matched.
  The only new output is the opt-in module helper, documented in the
  README and [recovery guide](../../../forensic-recovery.md).
- RFC 5322 §§3.3, 3.6.1, 4.3 and 5 and verified
  [erratum 6639](https://www.rfc-editor.org/errata/eid6639) informed
  checks for signed minutes, known zero, unknown local offsets,
  obsolete zone spacing and preservation of malformed evidence.
  RFC 6854 §2 changes originator addresses and leaves dates unchanged.
  Selection of the first occurrence remains a recovery policy.
