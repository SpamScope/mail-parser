# 02 Interpret MIME media types consistently

- Type: bug
- Status: blocked
- Blocked by: [01](01-baseline.md)
- Model: `gpt-6.3-astra`
- Thinking: `xhigh`

## What to build

Implement the [media type contract](../spec.md#mime-media-types).
Keep this work and its reproductions private under
[SECURITY.md](../../../../SECURITY.md). Follow the original report through
the public factories, the email feed parser, `RecoveringMessage`,
`BytesMessage`, `mime_header_view()`, part classification and the lazy tree.

## Regression tests first

- [ ] Apply the [regression contract](../spec.md#regression-contract).
  Retain both original advisory cases as permanent inert regressions.
  Exercise the reported string route and equivalent byte and file routes.
  Compare each against its comment-free control.
- [ ] In the multipart case assert the exact original attachment bytes,
  written file, text sibling, child order, roles and attachment index.
  In the HTML case assert the original text occurs once in `text_html`
  and once in the joined body, with no duplicate in `text_not_managed`.
- [ ] Keep the assessment's `text/plain (note)` and multipart/alternative
  cases. Assert the control and commented versions have identical
  effective structure and no new defects. Retain the distinct declaration.

## Acceptance

- [ ] Cover root and nested parts, folded fields, nested comments,
  quoted pairs, literal parentheses in quoted parameters, RFC 2231
  continuations, repeated declarations and digest defaults.
- [ ] Verify incomplete syntax and ambiguous input preserve evidence
  and neighbours. Check `has_defects`, category, part, occurrence, raw
  value and reason. A valid comment alone generates no diagnostic.
- [ ] Verify prebuilt caller trees remain unchanged. Preserve existing
  byte boundaries, transfer decoding, serialization limits, epilogue
  recovery and attached containers. No global header rewriting.
- [ ] Bound work with deterministic tests for input length and nesting.
  Document intentional differences and recovery limits.

## Verification

Run the new reproductions plus
`uv run pytest tests/test_advisory_mails.py tests/test_transfer_encoding.py tests/test_message_structure.py`
and the boundary, inline, epilogue, parameter and corpus suites.
Review each changed output against ticket 01 and record the full
[acceptance results](../spec.md#acceptance-and-compatibility).
