# 05 Compare the two Outlook converters independently

- Type: bug
- Status: ready-for-agent
- Blocked by: None
- Model: `gpt-6.2-sol`
- Thinking: `medium`

## What to build

Correct `tests/test_mail_parser.py::test_outlook_backend_parity` using
the [Outlook contract](../spec.md#outlook-and-verification). Leave
production backend selection unchanged.

## Regression tests first

- [ ] Apply the [regression contract](../spec.md#regression-contract).
  Keep `mail_outlook_1`. Reproduce the false pass with extract-msg
  installed. The current comparison enters extract-msg twice and
  msgconvert zero times. Count both the directly imported reference
  and the factory's choice, or observe their underlying operations.
- [ ] Add a deterministic test that fails if both sides select the
  same converter or if a deliberate difference in a compared result
  passes unnoticed. Run it even when the real tools are missing.

## Acceptance

- [ ] In the integration test invoke both conversion utilities explicitly
  once each, then parse each converted EML with independent cleanup.
  A spy must delegate to the real converter.
- [ ] Compare From, To, Subject, UTC date and sorted attachment names
  including duplicates and count. Allow documented differences in
  reconstructed bodies and line endings.
- [ ] Skip real parity only for missing prerequisites with an explicit
  reason. A converter failure with tools present fails the test.
  Preserve existing preference, fallback, error and cleanup tests.
- [ ] Confirm temporary files are removed even if a conversion, parse
  or comparison fails. Retain subprocess timeout and argument handling.

## Verification

Run `uv run pytest -ra tests/test_mail_parser.py tests/test_utils.py -k 'outlook or msgconvert or extract_msg'`.
Record converter versions and call counts. Require a real two-backend
pass on a provisioned runner for parity sign-off. Apply the
[compatibility criteria](../spec.md#acceptance-and-compatibility).
