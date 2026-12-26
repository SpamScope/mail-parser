# 05 Compare the two Outlook converters independently

- Type: bug
- Status: done
- Blocked by: None
- Model: `gpt-6.2-sol`
- Thinking: `medium`

## What to build

Correct `tests/test_mail_parser.py::test_outlook_backend_parity` using
the [Outlook contract](../spec.md#outlook-and-verification). Leave
production backend selection unchanged.

## Regression tests first

- [x] Apply the [regression contract](../spec.md#regression-contract).
  Keep `mail_outlook_1`. Reproduce the false pass with extract-msg
  installed. The current comparison enters extract-msg twice and
  msgconvert zero times. Count both the directly imported reference
  and the factory's choice, or observe their underlying operations.
- [x] Add a deterministic test that fails if both sides select the
  same converter or if a deliberate difference in a compared result
  passes unnoticed. Run it even when the real tools are missing.

## Acceptance

- [x] In the integration test invoke both conversion utilities explicitly
  once each, then parse each converted EML with independent cleanup.
  A spy must delegate to the real converter.
- [x] Compare From, To, Subject, UTC date and sorted attachment names
  including duplicates and count. Allow documented differences in
  reconstructed bodies and line endings.
- [x] Skip real parity only for missing prerequisites with an explicit
  reason. A converter failure with tools present fails the test.
  Preserve existing preference, fallback, error and cleanup tests.
- [x] Confirm temporary files are removed even if a conversion, parse
  or comparison fails. Retain subprocess timeout and argument handling.

## Verification

Run `uv run pytest -ra tests/test_mail_parser.py tests/test_utils.py -k 'outlook or msgconvert or extract_msg'`.
Record converter versions and call counts. Require a real two-backend
pass on a provisioned runner for parity sign-off. Apply the
[compatibility criteria](../spec.md#acceptance-and-compatibility).

## Evidence

- Parent `57b351234d15ea3660245f32a822f2b1891d41dc`, CPython 3.13.2,
  `src/mailparser/__init__.py`, extract-msg 0.58.2. Calling
  `test_outlook_backend_parity()` with delegating spies on the test
  import and both core references passed. The assertion on
  `(direct + factory, msgconvert)` failed with `(1 + 1, 0) != (1, 1)`.
- `PYTHONPATH=src .venv/bin/python -m pytest -o addopts= -q tests/test_mail_parser.py -k outlook_parity_checks`
  with the original factory choice failed twice (extract-msg called
  twice and the dropped duplicate went unnoticed). Both cases pass
  with direct calls. Injected conversion and parse failures and the
  failed comparison leave no EML files.
- Docker Debian bookworm, CPython 3.13.18, extract-msg 0.58.2 and
  libemail-outlook-message-perl 0.921-1 with libemail-address-perl.
  The selection above including `from_file_msg` passed 35 tests with
  305 deselected and no skips. Both real converters ran once in parity.
  The local macOS run skips parity because `msgconvert` is missing.
- A Perl dependency failure on the runner also exposed a silent
  conversion failure.
  `PYTHONPATH=src .venv/bin/python -m pytest -o addopts= -q tests/test_utils.py -k msgconvert_nonzero_exit`
  failed with `MailParserOSError not raised` before the fix. Exit 2
  previously returned the empty temporary file. The wrapper now
  discards the failed output and raises with the exit code alone.
  The test checks cleanup, arguments, stderr suppression and timeout.
- `PYTHONPATH=src .venv/bin/python -m pytest -o addopts= -q tests/test_mail_parser.py -k outlook_folded_subject`
  showed one added space between adjacent folded encoded words on
  `mail_outlook_1` via extract-msg. The corrected Subject now matches
  both the transport header and MAPI. Conflicts, controls and unrelated
  differences leave the converter output unchanged.
- Both conversions yield five matching image names. Perl also produces
  one unnamed inline `application/rtf` body under `multipart/alternative`
  (19,090 bytes). Only the parity test accounts for this separately.
  A named RTF still counts. Production keeps all six attachments.
  Review replaced a redundant count check with an independent list
  of all five expected names and an exact total of six on the Perl
  side. A change in the converter output requires fixture review.
- RFC 5322 §§2.2, 3.3, 3.6.1–3, 3.6.5, 4 and 5, verified errata,
  RFC 6854 §2, RFC 2047 §§5–6, RFC 2046 §5.1.4 and RFC 2183 §2.
  RFC 2047 §6.2 governs the corrected Subject. No receiver syntax,
  defect handling, backend preference or attachment handling changed.
