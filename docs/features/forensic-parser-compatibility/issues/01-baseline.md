# 01 Preserve the existing public contract

- Type: task
- Status: done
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

- [x] Record the assessment baseline and current parent SHA, local
  package path, Python version, test counts and existing skips. Reconcile
  changes since 4.18.0 separately from this work.
- [x] Run every existing corpus case. Keep the 69 original cases,
  legacy runtime expectations and seeded names. Check raw field order,
  payload bytes, MIME tree roles and diagnostics beyond the snapshot.
- [x] On ordinary messages compare byte, file and binary-stream routes.
  Compare text and text-stream routes with equivalent decoded inputs.
  Keep documented octet differences for already decoded text.
- [x] Check repeated lazy reads, reparse and caller-owned Message objects.
  Compare semantic JSON, CLI and attachment output in temporary directories.
- [x] Prove the comparison detects a changed field and a missing part
  using copies of test data. Report which case and field differed.
  Leave the committed corpus expectations untouched.

## Verification

Run the new controls and
`uv run pytest tests/test_corpus_regression.py tests/test_input_octet_preservation.py tests/test_message_structure.py`.
Record the baseline before starting dependent changes. Each fix adds
its own failing test under the [regression contract](../spec.md#regression-contract).

## Local evidence

- The tree of 4.18.0 matches the assessment revision
  `3f6598233623a309211544a9582fbdfb357de89d`. Parent
  `57b351234d15ea3660245f32a822f2b1891d41dc` adds eight planning
  documents only. The original suite passed 3,621 tests and 11 subtests
  with no skips on Python 3.13.2.
- From the repository root, `PYTHONPATH=src .venv/bin/python -m pytest -o addopts= -q`
  imported `src/mailparser/__init__.py`. The three files above passed
  238 tests before implementation. All 69 seeded corpus cases matched,
  including a separate local comparison of stored field order, encoded
  payloads, decoded bytes, MIME trees and diagnostics. No fixture or
  legacy expectation changed.
- Adding `tests/test_forensic_compatibility.py` and both
  `tests/test_caller_message_*.py` files gave 382 passes with no skips.
  The new controls also passed against the exported parent. Changing
  the Subject and dropping a part in copies triggered assertions at
  `ordinary/bytes/mail/subject` and `ordinary/bytes/mime_tree`.
- Tests only. RFC 5322 §§2.2, 3.6, 4 and 5, its verified errata and
  RFC 6854 §2 informed checks for folded and repeated fields, ordinary
  mailbox syntax and safe output. Existing obsolete address controls
  remain in place. RFC 2045 §6.8, RFC 2046 §5.1.1 and RFC 2183 §2
  informed the multipart, decoded attachment and file checks.
