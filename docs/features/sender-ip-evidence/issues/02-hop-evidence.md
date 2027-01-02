# 02 Preserve evidence from one receiver

- Type: task
- Status: done
- Blocked by: [01](01-baseline.md)
- Model: `gpt-6.3-astra`
- Thinking: `xhigh`

## What to build

Implement the internal occurrence reader for the [public contract](../spec.md#public-contract).
Share the scanner in received.py and the candidate logic in utils.py with
existing diagnostics. Keep the distinction between candidates and selection.

## Acceptance

- [x] Assert stored folds, receiver, occurrence and ordered candidates across string, bytes,
  file and caller Message inputs.
- [x] Cover current, obsolete and malformed trace syntax. Assert recovered evidence, defects and
  intact adjacent fields.
- [x] Verify that repeated identical addresses collapse and conflicting addresses remain
  available without a selection.
- [x] Read only indexed values. Keep work linear in field size and retain raw text once. No new
  parse-time scans.
