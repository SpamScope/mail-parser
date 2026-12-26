# 03 Preserve valid UTF-8 in public header views

- Type: bug
- Status: blocked
- Blocked by: [01](01-baseline.md)
- Model: `gpt-6.3-astra`
- Thinking: `high`

## What to build

Implement the [UTF-8 contract](../spec.md#utf-8-header-views).
Trace `fetch_header()`, `get_header()`, `_build_header_index()` and
`_dynamic_value()`. Preserve the distinction between stored values,
policy results and decoded display text.

## Regression tests first

- [ ] Apply the [regression contract](../spec.md#regression-contract).
  Use a CRLF message with Date, From, `Subject: Café` encoded in UTF-8
  and an ordinary body. Before the fix, bytes give `Caf��` through
  `get_header()` and the raw array while `mail.subject` gives `Café`.
  Assert `Café` through all three, and exact stored octets
  `43 61 66 c3 a9`. Include ASCII and string controls.
- [ ] Repeat through file, binary stream, caller compat32 Message,
  text stream and CLI JSON. Confirm no new defect for valid UTF-8.

## Acceptance

- [ ] For repeated and folded headers verify occurrence order, original
  folding in raw JSON, decoded Subject semantics and literal encoded
  words in raw views. Test decomposed Unicode and a neighbouring field.
- [ ] Exercise invalid UTF-8, surrogate escapes, unsupported charsets,
  caller Header objects and alternative policies. Keep existing defects,
  safe JSON and the caller's original values. No lossy error handler.
- [ ] Verify addresses, Received attribution, literal header names,
  computed properties, missing headers and repeated lookups retain their
  contracts. Preserve indexed lookup and bounded work.
- [ ] Document the limits of raw views and caller-provided messages.

## Verification

Run new tests and
`uv run pytest tests/test_subject_unfolding.py tests/test_header_object_values.py tests/test_international_addresses.py`.
Include caller-message, Received, header decoding and corpus tests.
Record the [compatibility results](../spec.md#acceptance-and-compatibility).
