# 06 Verify the declared Python range and Outlook dependencies

- Type: task
- Status: blocked
- Blocked by: [05](05-outlook-parity.md)
- Model: `gpt-6.2-sol`
- Thinking: `high`

## What to build

Reconcile `pyproject.toml`, `.github/workflows/main.yml` and the
[verification requirements](../spec.md#acceptance-and-compatibility).
The package declares Python 3.9 while the current Linux matrix starts
at 3.10. Preserve the supported range and existing jobs.

## Acceptance

- [ ] Document the missing 3.9 run before changing CI. Add a repeatable
  minimum-runtime job for the core, using compatible test dependencies
  and the actual selected interpreter. Assert the version and imported
  project path in job output. Keep the 3.10–3.15 jobs and Windows checks.
- [ ] Keep optional converter requirements separate from stdlib-only
  parsing. On at least one provisioned Linux job require both converters,
  run the real parity test and fail if it is skipped or missing.
- [ ] Demonstrate that a missing backend cannot yield a green parity
  result on that job. Retain the explicit optional skip locally.
- [ ] Verify package metadata, install instructions and the test matrix
  agree. Record any unsupported dependency as an open blocker.
  Do not silently drop a runtime or change the support policy.
- [ ] Keep verification independent of release and publishing steps.
  Follow the [regression contract](../spec.md#regression-contract) for
  any newly discovered failure.

## Verification

Inspect job logs for the candidate SHA, Python executable, patch version,
package path, test counts and skip reasons. Preserve results for both
the core-only and the provisioned integration environments. A workflow
syntax check alone cannot establish runtime compatibility.
