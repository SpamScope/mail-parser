# 03 Preserve valid UTF-8 in public header views

- Type: bug
- Status: done
- Blocked by: [01](01-baseline.md)
- Model: `gpt-6.3-astra`
- Thinking: `high`

## What to build

Implement the [UTF-8 contract](../spec.md#utf-8-header-views).
Trace `fetch_header()`, `get_header()`, `_build_header_index()` and
`_dynamic_value()`. Preserve the distinction between stored values,
policy results and decoded display text.

## Regression tests first

- [x] Apply the [regression contract](../spec.md#regression-contract).
  Use a CRLF message with Date, From, `Subject: Café` encoded in UTF-8
  and an ordinary body. Before the fix, bytes give `Caf��` through
  `get_header()` and the raw array while `mail.subject` gives `Café`.
  Assert `Café` through all three, and exact stored octets
  `43 61 66 c3 a9`. Include ASCII and string controls.
- [x] Repeat through file, binary stream, caller compat32 Message,
  text stream and CLI JSON. Confirm no new defect for valid UTF-8.

## Acceptance

- [x] For repeated and folded headers verify occurrence order, original
  folding in raw JSON, decoded Subject semantics and literal encoded
  words in raw views. Test decomposed Unicode and a neighbouring field.
- [x] Exercise invalid UTF-8, surrogate escapes, unsupported charsets,
  caller Header objects and alternative policies. Keep existing defects,
  safe JSON and the caller's original values. No lossy error handler.
- [x] Verify addresses, Received attribution, literal header names,
  computed properties, missing headers and repeated lookups retain their
  contracts. Preserve indexed lookup and bounded work.
- [x] Document the limits of raw views and caller-provided messages.

## Verification

Run new tests and
`uv run pytest tests/test_subject_unfolding.py tests/test_header_object_values.py tests/test_international_addresses.py`.
Include caller-message, Received, header decoding and corpus tests.
Record the [compatibility results](../spec.md#acceptance-and-compatibility).

## Local evidence

On CPython 3.13.2, run from the repository root with `SRC` set to the
exported parent `$BASE/src` or the candidate
`src`. Each imported `$SRC/mailparser/__init__.py`.

```sh
PYTHONPATH="$SRC" .venv/bin/python -m pytest -o addopts= -q --tb=short \
  tests/test_utf8_header_views.py \
  tests/test_mail_parser.py::test_raw_suffix_survives_eight_bit_headers
```

- Parent `57b351234d15ea3660245f32a822f2b1891d41dc` failed 17 checks
  and passed 10 controls. The bytes, file, binary stream and compat32
  caller results were `('Café', 'Caf��', ['Caf��'])`. The candidate
  returned `('Café', 'Café', ['Café'])` with the same stored bytes.
  All 27 passed locally on Python 3.9 through 3.15.

- The wider header, caller, Received, address, date, corpus and fuzz
  selection passed 2,102 tests and 11 subtests. The Outlook integration
  test skipped because `msgconvert` was absent from PATH. See
  [05](05-outlook-parity.md) for the separate integration run.
  The 30 outer error guard tests passed after moving the raw-view
  error injection to `literal_text` and checking the exception cause.

- Across 69 cases, 1,950 comparisons of `get_header()` and raw views
  yielded 10 corrections. In `mail_test_12` on bytes and file input,
  `C3 BC` now reads as `ü` instead of `��` in `get_header()` for To,
  X-Original-To and Received, plus `to_raw` and `x_original_to_raw`.
  The indexed attribution test covers this distinction. The special
  `received_raw` list and hop trust still use the original policy.
  No baseline fingerprint changed.

- Dynamic raw arrays retain stored folds, repetitions, encoded words
  and decomposed text, including when a policy presents different text.
  The 8-bit regression now requires `caf\xe9` for the undecodable E9
  octet previously shown as `caf�`. The decoded failure and diagnostic
  keep their existing `\udce9` representation. Literal escapes can
  also appear in ordinary text. Preserve the input for byte comparisons.

- Checked RFC 5322 §§2.2, 3.2–3.6, 4 and 5, its updates and verified
  errata including 1905, 1908 and 3979. Tests preserve obsolete folding
  on receipt and keep raw evidence separate from decoded display.
  RFC 6532 §3 permits UTF-8, RFC 2047 §§5–6 govern encoded words,
  and RFC 6854 §2 and RFC 5321 §4.4 informed the unchanged address
  and trace selection checks. No wire generation changed.

- During review the same focused run showed a lost `CUSTOM:` prefix
  on a literal replacement character for both a cloned factory and
  a registered Subject class. Inheriting Compat32 without overriding
  its fetch still gave `Caf��`. A fresh EmailPolicy could also collapse
  two distinct malformed octets. The tests now cover all four paths.
  The parser checks the actual fetch implementation and registered
  field type before recovering octets. A caller's custom rendering
  remains authoritative for `get_header()`.
