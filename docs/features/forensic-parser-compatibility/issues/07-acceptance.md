# 07 Review the combined changes and forensic evidence

- Type: review
- Status: done
- Depends on: [01](01-baseline.md), [02](02-media-types.md),
  [03](03-header-views.md), [04](04-date-offset.md),
  [05](05-outlook-parity.md), [06](06-runtime-coverage.md)
- Model: `gpt-6.3-astra`
- Thinking: `xhigh`

## What to verify

Compare the integrated candidate against the recorded baseline and
each individual correction. Apply the [regression contract](../spec.md#regression-contract)
and [acceptance criteria](../spec.md#acceptance-and-compatibility).
This ticket records readiness. It grants no publication or release authority.

## Acceptance

- [x] For each fix link the original case, the failing public assertion
  on the parent, the passing unchanged test on the candidate and the
  valid, obsolete and malformed controls where applicable. Include the
  Outlook false pass and the arithmetic demonstration for the new API.
- [x] Compare all baseline cases and new fixtures. Record reviewed
  differences per input route and output field. Confirm no unexplained
  difference, deleted fixture, new unexpected skip or weakened test.
- [x] Add a combined benign message with a commented MIME declaration,
  UTF-8 Subject, quarter-hour Date, body and attachment. Compare public
  views, original octets, tree links, CLI, written bytes and repeated
  reads. Include a variant with one recoverable neighbouring defect
  and verify it remains attributed to the right occurrence or part.
- [x] Confirm all applicable CI jobs and real converter parity on the
  exact candidate. Keep missing or inconclusive evidence open.
- [x] Review RFC sections, applicable errata, resource limits and the
  dedicated security review for each change. Keep private details
  within the coordinated disclosure process.
- [x] Align README and forensic documentation. Explain that
  `has_defects=False` describes implemented checks, the differences
  between raw and decoded views, and the optional exact offset API.
  Avoid universal claims of compliance or absence of regressions.

## Verification

Run `uv run ruff check .`, `uv run ruff format --check src tests`,
`uv run pytest` and pre-commit on all changed files. Review each
individual ticket's focused checks. Record SHA, environment, commands,
results, differences and residual limitations. Reopen the owning ticket
for any failed criterion. A discovered bug needs its own permanent test.

## Assessment context

The implementation follows the documents-only parent
`57b351234d15ea3660245f32a822f2b1891d41dc` on
`feature/forensic-parser-compatibility`. Local results below refer to
the working tree before publication. The test target includes new files outside the index.
The SHA-256 of the sorted source, test, workflow and dependency manifest
is `7808fe40d0665aedb2230148ac9ffefbd0040735ce563ecd496b1f3905035557`.

```sh
git ls-files -co --exclude-standard -- src tests .github/workflows/main.yml pyproject.toml uv.lock |
  LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256
```

For parent comparisons export the planning commit into an empty
directory `$BASE`. Run the candidate tests from the checkout with
`PYTHONPATH="$BASE/src"` and again with `PYTHONPATH=src`. Confirm
`mailparser.__file__` points to the chosen `src/mailparser/__init__.py`.

## Comparisons

- [01](01-baseline.md) retains all 69 original cases. No differences
  in fingerprints, ordered raw fields and payloads, MIME trees,
  diagnostics, reconstructed text or raw Subject on CPython 3.13.2.
  No fixture or expected hash was edited. [03](03-header-views.md)
  lists all 10 corrected results in 1,950 additional field comparisons.
- [02](02-media-types.md) records the two reported failures, controls,
  additional plain and alternative cases and review regressions.
  [04](04-date-offset.md) records the precision loss and all 21 date
  comparisons. [05](05-outlook-parity.md) covers the original false
  pass, real backend differences and error handling. [06](06-runtime-coverage.md)
  covers the environment checks and rejection of missing parity results.
- On CPython 3.13.2,
  `python -m pytest -o addopts= -q tests/test_forensic_compatibility.py`
  passed four controls on the parent. Both combined tests failed at
  `reference.text_plain == ["hello"]` with an empty list. All six pass
  on the candidate. On five routes the single opaque part becomes a
  container, text and one attachment. Both JSON views now contain
  the recovered body and attachment. The CLI and API write exactly
  `00 ff 0d 0a`. The Subject in the two affected views changes from
  `Caf��` to `Café` on bytes, file and binary stream. String and text
  stream already matched. UTC and `+5.8` stay unchanged. The new
  helper gives 345. Only the damaged variant records the second
  X-Note on part 0. Repeated reads and a second parse preserve the
  original fields, leaf data and source file.

## Standards

Two behavior findings and two maintainability observations were addressed.

1. `utils.py` selected stored text over a custom factory's Subject
   containing a literal replacement character. The header policy now
   controls custom displays, including per-field registry mappings.
1. An unfinished comment masked the existing empty-subtype reason.
   Both are reported together with the original field.
1. The repeated route selection now lives in `tests/parse_routes.py`.
1. The repeated first read, second read and reparse checks now share
   `_check_reads` in the combined test module.

## Spec

Three behavior or verification findings and one scope clarification
were addressed.

1. A split RFC 2231 section could cause the remaining sections to
   form a new boundary. The parser excludes the damaged continuation
   family, preserves its declaration and keeps independent parameters.
1. The UTF-8 test matrix now covers inherited default fetching,
   custom factories and custom registry entries. The old exact policy
   class check failed in both directions.
1. The Outlook test compared normalized names but did not check the
   original count independently. It now checks five expected names,
   both converter calls and all six Perl results including the RTF.
1. The [Outlook contract](../spec.md#outlook-and-verification) records
   the two additional production fixes from the first real comparison.
   Both have their own regression tests.

Standards had four observations, chiefly loss of a caller's display.
Spec had four, chiefly selection of a boundary from incomplete sections.

## Defensive and RFC review

A dedicated reviewer checked the changed data paths, the deterministic
work limits, literal header lookup, Received attribution, attachment
handling, subprocess arguments, timeout and cleanup. No new security
finding was confirmed. Parsing still performs no network access, XML
processing or archive extraction. The workflow reads pytest's own
JUnit XML. The review used local controls and existing defensive tests.

The reviewer also reproduced an order-dependent test problem on both
parent and candidate. The CLI's closed stderr handler caused 806 file
lookups against a limit of 418. Running the following two tests in order
now passes after isolating the handler and log level in the CLI test.
The work allowance is unchanged.

```sh
PYTHONPATH=src .venv/bin/python -m pytest -o addopts= -q \
  tests/test_parser_error_guards.py::TestOuterNet::test_cli_exits_non_zero_without_traceback_on_stdout \
  tests/test_attachment_names_on_disk.py::test_lookups_of_a_batch_have_an_allowance
```

Checked the [standards in the specification](../spec.md#standards),
updates and verified errata on 2026-12-26. RFC 5322 §§2.2, 3.2–3.6,
4 and 5 informed folding, Date, addresses and trace handling. Errata
1905, 1908, 3979 and 6639 were considered. RFC 6854 §2 and RFC 5321
§4.4 concern address and trace controls. RFC 2045 §§1, 5–7 including
errata 512 and 2586, RFC 2046 §§5.1–5.2, RFC 2183 §2 and RFC 2231
§§3–4 informed type, delimiter, transfer and attachment checks.
RFC 6532 §3 and RFC 2047 §§5–6 informed UTF-8 and Subject handling.
The tests distinguish obsolete receiver syntax from damaged input.
Recovery choices and diagnostic wording are project policy.

No confirmed RFC parsing issues were found in the examined scope.
This review covers the resulting diff. It cannot certify all syntax,
external converters, runtimes or possible input.

## Final local verification

All runs imported the checkout's `src/mailparser/__init__.py`. The two
macOS and Linux environments with extract-msg used version 0.58.2.
The isolated core environments used the locked test group alone.

| Environment                                                                       | Passed | Skipped | Reason                                        |
| --------------------------------------------------------------------------------- | -----: | ------: | --------------------------------------------- |
| Debian bookworm container, CPython 3.13.18                                        |  3,741 |       0 | Both converters installed, parity gate passed |
| macOS, CPython 3.13.2                                                             |  3,740 |       1 | No local msgconvert                           |
| macOS core, each of 3.9.25, 3.10.22, 3.11.11, 3.12.16, 3.13.18, 3.14.8 and 3.15.3 |  3,727 |      14 | Optional Outlook dependencies absent          |

The macOS coverage run reported 98% including branches. Pytest also
reported 11 successful subtests on 3.10 and later. Two timing checks
failed on 3.9 and 3.13 during an earlier concurrent run. Both passed
in the final full suites with reduced concurrency and unchanged thresholds.
The checks remain sensitive to competing CPU load.

```sh
uv run --no-sync ruff check .
uv run --no-sync ruff format --check src tests
PYTHONPATH=src uv run --no-sync pytest -o addopts= --strict-markers --strict-config -q -ra \
  --cov=src/mailparser --cov-branch --cov-report=term:skip-covered --junitxml=results.xml
PYTHONPATH=src python -m pytest -p no:cacheprovider -o addopts= --strict-config --strict-markers -q -ra --tb=short
```

The last command uses each core interpreter. Linux used the same tests
with JUnit enabled, the checkout mounted read-only and networking
disabled. The writer test now uses its own temporary directory and
checks the complete filename multiset. The original run attempted to
write into the checkout. The workflow's parity assertion passed on the
final Linux XML. Pre-commit checks cover modified and new files.

An independent replay on every listed Python series compared ordinary
and commented versions through strings, bytes, file, both streams and
the stdin JSON CLI. The parent on 3.13.2 lost the attachment and left
the HTML unclassified. The candidate matched both ordinary controls.
The saved attachment matched the input bytes exactly, SHA-256
`8047fd1993d3dfb9c1f03cb901b7790123d9b7ef86dfcd71b1aebd1189752526`.
The HTML occurred once. The additional plain and alternative cases,
stored UTF-8 bytes, exact minutes and diagnostic controls passed.
The final focused run passed 155 tests.

## Hosted verification

[PR 214](https://github.com/SpamScope/mail-parser/pull/214) targets
`develop` at head `419bde53a7798d62ca9beaa127f15f1960627cd4`.
The public branch starts at `3f65982` and excludes the planning history.
The manifest above matches the published commit. The [push](https://github.com/SpamScope/mail-parser/actions/runs/52014899615)
and [pull request](https://github.com/SpamScope/mail-parser/actions/runs/52014923214)
each passed all eight applicable jobs. Docker publishing was skipped
by the workflow condition on both runs.

- The core job used CPython 3.9.25. It passed 3,727 tests with the 14
  expected optional Outlook skips.
- Linux CPython 3.10.22, 3.11.18, 3.12.16, 3.13.18, 3.14.11 and
  3.15.3 each passed 3,741 tests and 11 subtests without skips. The
  3.13 job required real Outlook parity. The Linux jobs verified the
  interpreter in `.venv/bin/python` and imported the source checkout.
- The Windows 3.13 attachment writer job passed all 69 tests.

These results cover the PR head only. Merging and releasing remain separate.
