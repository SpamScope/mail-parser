# 01 Record the compatibility baseline

- Type: task
- Status: done
- Blocked by: None
- Model: `gpt-6.3-astra`
- Thinking: `high`

## What to build

Inventory existing callers and expectations before changing the selector. Use the
[legacy contract](../spec.md#legacy-projection) to separate intentional changes
from regressions.

## Acceptance

- [x] Record the revision, Python version and passing baseline command for the existing IP and
  UTF-8 tests.
- [x] Map each affected assertion to unchanged behavior or an explicit migration case, including
  blank trust.
- [x] Add passing controls for exact host, no trace and repeated reads using synthetic data.
  Keep private samples out.
- [x] List the expected status, candidates and selected IP for each decision row in the test
  plan.

## Baseline and migration results

At `4b9a0c266a84726a8db1cc453681ffda5855d7cc` on Python 3.13.2,
724 passed and one skipped (msgconvert unavailable).

```sh
.venv/bin/python -m pytest -q -o addopts= tests/test_mail_parser.py \
  tests/test_received_lexical.py tests/test_sender_address_ambiguity.py \
  tests/test_utf8_header_views.py tests/test_parser_error_guards.py
```

- Existing method and CLI consumers still receive a string or None.
  Exact ASCII matches work. Blank selectors and missing fields still yield None.
- Five expectations using the qmail fixture now yield None because its
  newest field lacks a receiver. The older address stays in received_raw.
- Partial selectors and Unicode selectors yield None. Exact ASCII hostname
  controls retain the original UTF-8 header view checks.
- A private relay stays in candidates without selecting an earlier peer.
  Equivalent IPv6 spellings collapse and mapped IPv6 retains its family.
- The [decision matrix](../spec.md#selection-and-comparison) is exercised
  by test_no_trace and test_decision in tests/test_sender_ip_evidence.py,
  including expected ordered candidates, reasons and null selections.
