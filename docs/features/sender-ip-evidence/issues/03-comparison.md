# 03 Publish the evidence API

- Type: task
- Status: done
- Blocked by: [02](02-hop-evidence.md)
- Model: `gpt-6.3-astra`
- Thinking: `xhigh`

## What to build

Add the public method in core.py following the [decision table](../spec.md#selection-and-comparison).
Validate caller arguments separately from reading message data.

## Acceptance

- [x] Assert the entire dict for every row, including precedence, nulls and ordered
  reasons.
- [x] Cover equivalent IPv6 spellings, private peers, mapped addresses, invalid caller arguments
  and different receivers.
- [x] Changing or omitting the observation cannot alter candidates or resolve ambiguity. Verify
  independent repeated calls.
- [x] Check JSON encoding, unchanged mail views and defects, and no logging
  of observations. Compare mail_json before and after the call byte for
  byte, including when the observed IP already appears in the message.
