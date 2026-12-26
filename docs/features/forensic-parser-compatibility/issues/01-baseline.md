# 01 Preserve the existing public contract

- Type: task
- Status: ready-for-agent
- Blocked by: None
- Model: `gpt-6.2-sol`
- Thinking: `high`

## What to build

Establish the comparison required by the
[compatibility criteria](../spec.md#acceptance-and-compatibility).
Reuse the corpus snapshot and the existing tests for input octets,
message structure and caller-owned messages. Keep production code
unchanged. Limit new helpers to missing comparisons.

## Acceptance

- [ ] Record the assessment baseline and current parent SHA, local
  package path, Python version, test counts and existing skips. Reconcile
  changes since 4.18.0 separately from this work.
- [ ] Run every existing corpus case. Keep the 69 original cases,
  legacy runtime expectations and seeded names. Check raw field order,
  payload bytes, MIME tree roles and diagnostics beyond the snapshot.
- [ ] On ordinary messages compare byte, file and binary-stream routes.
  Compare text and text-stream routes with equivalent decoded inputs.
  Keep documented octet differences for already decoded text.
- [ ] Check repeated lazy reads, reparse and caller-owned Message objects.
  Compare semantic JSON, CLI and attachment output in temporary directories.
- [ ] Prove the comparison detects a changed field and a missing part
  using copies of test data. Report which case and field differed.
  Leave the committed corpus expectations untouched.

## Verification

Run the new controls and
`uv run pytest tests/test_corpus_regression.py tests/test_input_octet_preservation.py tests/test_message_structure.py`.
Record the baseline before starting dependent changes. Each fix adds
its own failing test under the [regression contract](../spec.md#regression-contract).
