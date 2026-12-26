# 04 Expose exact UTC offsets without changing legacy output

- Type: enhancement
- Status: blocked
- Blocked by: [01](01-baseline.md)
- Model: `gpt-6.2-sol`
- Thinking: `high`

## What to build

Implement the [date offset contract](../spec.md#date-offset-precision)
in `dates.py`, the parser's date state and the package exports.
Expose `mailparser.get_timezone_offset_minutes(mail)` for a MailParser
instance. Document signed minutes and the unknown-offset result.

## Regression tests first

- [ ] Apply the [regression contract](../spec.md#regression-contract).
  Preserve `Thu, 1 Oct 2026 12:00:00 +0545` as a regression.
  Assert UTC `2026-10-01T06:15:00+00:00`, legacy `+5.8` and exact
  integer 345. Demonstrate that reconstructing minutes from the legacy
  field gives 348. Pair it with `+0530` and a negative offset.
- [ ] Parameterize every row in the spec. Verify known zero and
  unknown local offsets remain distinguishable.

## Acceptance

- [ ] Carry exact minutes from the selected first Date. Keep raw tokens
  and existing UTC, timezone and diagnostic behavior for every case.
- [ ] Test absent, invalid, repeated and obsolete dates, unknown zones,
  weekday mismatch, leap second, out-of-range date and parser reuse.
  A subsequent Date, Resent-Date or Received must never supply the
  selected offset. No stale state after a failed or empty parse.
- [ ] Keep `convert_mail_date()`, full/partial JSON, CLI, dynamic headers
  and hop delays unchanged. Add usage and compatibility documentation.

## Verification

Run the new cases and
`uv run pytest tests/test_date_recovery.py tests/test_received_corpus.py tests/test_corpus_regression.py`.
Compare the [public outputs](../spec.md#acceptance-and-compatibility).
