# 06 Verify the declared Python range and Outlook dependencies

- Type: task
- Status: implemented, hosted CI pending
- Blocked by: None
- Model: `gpt-6.2-sol`
- Thinking: `high`

## What to build

Reconcile `pyproject.toml`, `.github/workflows/main.yml` and the
[verification requirements](../spec.md#acceptance-and-compatibility).
The package declares Python 3.9 while the current Linux matrix starts
at 3.10. Preserve the supported range and existing jobs.

## Acceptance

- [x] Document the missing 3.9 run before changing CI. Add a repeatable
  minimum-runtime job for the core, using compatible test dependencies
  and the actual selected interpreter. Assert the version and imported
  project path in job output. Keep the 3.10–3.15 jobs and Windows checks.
- [x] Keep optional converter requirements separate from stdlib-only
  parsing. On at least one provisioned Linux job require both converters,
  run the real parity test and fail if it is skipped or missing.
- [x] Demonstrate that a missing backend cannot yield a green parity
  result on that job. Retain the explicit optional skip locally.
- [x] Verify package metadata, install instructions and the test matrix
  agree. Record any unsupported dependency as an open blocker.
  Do not silently drop a runtime or change the support policy.
- [x] Keep verification independent of release and publishing steps.
  Follow the [regression contract](../spec.md#regression-contract) for
  any newly discovered failure.

## Verification

Inspect job logs for the candidate SHA, Python executable, patch version,
package path, test counts and skip reasons. Preserve results for both
the core-only and the provisioned integration environments. A workflow
syntax check alone cannot establish runtime compatibility.

## Evidence before changing CI

- At `57b351234d15ea3660245f32a822f2b1891d41dc` the Linux matrix
  started at 3.10. There was no 3.9 job despite `requires-python = ">=3.9"`,
  the 3.9 classifier and the README. Windows exercised 3.13 only.
- An exported parent with CPython 3.9.25, pytest 8.4.2 and
  `PYTHONPATH=src` imported `src/mailparser/__init__.py`. Running
  `python -m pytest -p no:cacheprovider -o addopts= --strict-config --strict-markers -q -ra --tb=short`
  with only the locked test group gave 3,608 passes, 12 skips and
  one failure. Parity tried to import the absent optional extract-msg.
- After [05](05-outlook-parity.md), running the parity node alone with
  `--junitxml=junit.xml` returned success with one skip both when
  extract-msg was missing (3.9.25) and when msgconvert was missing
  (3.13.2). The previous CI checked only the pytest exit status.

## Local verification

- The independent core job uses
  `uv sync --locked --python 3.9 --no-default-groups --group test --no-install-project`.
  The workflow commands ran in a local macOS copy with CPython 3.9.25
  at `.venv/bin/python` and imported `src/mailparser/__init__.py`.
  Before the two combined cases in [07](07-acceptance.md),
  `PYTHONPATH=src .venv/bin/python -m pytest --no-cov` passed 3,717 tests.
  All 14 skips required extract-msg, including the corrected parity test
  and the new Subject test. The version check rejected a 3.13.2
  interpreter when 3.10 was requested.
- The existing 3.10–3.15 Linux jobs select the setup interpreter and
  use the activated environment for pytest and CLI checks. A locked
  sync dry run selected extract-msg 0.58.2 for each interpreter.
  The Debian instructions and CI install both Perl packages. The
  Windows job, publishing conditions and package metadata are unchanged.
- The 3.13 JUnit check exited 1 on both real skips above and on
  synthetic reports with a missing, duplicated, failed or errored
  parity test. An unrelated skipped test did not block a passing result.
  The same check passed on the full Linux report from Docker with
  the two converters in [05](05-outlook-parity.md), CPython 3.13.18,
  3,741 tests and 11 subtests passed, zero skips after review.
- RFC 5322 §§2–5, errata and RFC 6854 §2 were checked for relevance.
  Only CI provisioning and test reporting changed. No message syntax,
  obsolete input handling, recovery or diagnostics changed in this task.
- Hosted Linux and Windows results for the candidate SHA remain open.
  See [07](07-acceptance.md) for combined local runs.
