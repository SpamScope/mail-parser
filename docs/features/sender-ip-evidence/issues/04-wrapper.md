# 04 Delegate the legacy API

- Type: task
- Status: done
- Blocked by: [03](03-comparison.md)
- Model: `gpt-6.3-astra`
- Thinking: `xhigh`

## What to build

Replace the old walk with the [legacy projection](../spec.md#legacy-projection).
Use one decision path and retain helpers still used by other consumers.

## Acceptance

- [x] Assert parity with the offline dict projection for all valid selectors, both positional
  and keyword calls.
- [x] Check blank, partial, case-varied and root-qualified hostnames. Preserve unrelated UTF-8
  coverage from ticket 01.
- [x] Prove that older occurrences cannot change a decision, including for private peers and
  unavailable receivers.
- [x] Record each changed baseline result and its rationale. Preserve literal lookup for headers
  sharing API names.
