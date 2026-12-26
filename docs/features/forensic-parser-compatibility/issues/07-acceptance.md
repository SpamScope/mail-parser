# 07 Review the combined changes and forensic evidence

- Type: review
- Status: blocked
- Blocked by: [01](01-baseline.md), [02](02-media-types.md),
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

- [ ] For each fix link the original case, the failing public assertion
  on the parent, the passing unchanged test on the candidate and the
  valid, obsolete and malformed controls where applicable. Include the
  Outlook false pass and the arithmetic demonstration for the new API.
- [ ] Compare all baseline cases and new fixtures. Record reviewed
  differences per input route and output field. Confirm no unexplained
  difference, deleted fixture, new unexpected skip or weakened test.
- [ ] Add a combined benign message with a commented MIME declaration,
  UTF-8 Subject, quarter-hour Date, body and attachment. Compare public
  views, original octets, tree links, CLI, written bytes and repeated
  reads. Include a variant with one recoverable neighbouring defect
  and verify it remains attributed to the right occurrence or part.
- [ ] Confirm all applicable CI jobs and real converter parity on the
  exact candidate. Keep missing or inconclusive evidence open.
- [ ] Review RFC sections, applicable errata, resource limits and the
  dedicated security review for each change. Keep private details
  within the coordinated disclosure process.
- [ ] Align README and forensic documentation. Explain that
  `has_defects=False` describes implemented checks, the differences
  between raw and decoded views, and the optional exact offset API.
  Avoid universal claims of compliance or absence of regressions.

## Verification

Run `uv run ruff check .`, `uv run ruff format --check src tests`,
`uv run pytest` and pre-commit on all changed files. Review each
individual ticket's focused checks. Record SHA, environment, commands,
results, differences and residual limitations. Reopen the owning ticket
for any failed criterion. A discovered bug needs its own permanent test.
