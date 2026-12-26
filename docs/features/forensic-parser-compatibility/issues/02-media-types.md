# 02 Interpret MIME media types consistently

- Type: bug
- Status: done
- Blocked by: None
- Model: `gpt-6.3-astra`
- Thinking: `xhigh`

## What to build

Implement the [media type contract](../spec.md#mime-media-types).
Keep original reports and private samples confidential under
[SECURITY.md](../../../../SECURITY.md). Trace the synthetic cases through
the public factories, the email feed parser, `RecoveringMessage`,
`BytesMessage`, `mime_header_view()`, part classification and the lazy tree.

## Regression tests first

- [x] Apply the [regression contract](../spec.md#regression-contract).
  Retain both original advisory cases as permanent inert regressions.
  Exercise the reported string route and equivalent byte and file routes.
  Compare each against its comment-free control.
- [x] In the multipart case assert the exact original attachment bytes,
  written file, text sibling, child order, roles and attachment index.
  In the HTML case assert the original text occurs once in `text_html`
  and once in the joined body, with no duplicate in `text_not_managed`.
- [x] Keep the assessment's `text/plain (note)` and multipart/alternative
  cases. Assert the control and commented versions have identical
  effective structure and no new defects. Retain the distinct declaration.

## Acceptance

- [x] Cover root and nested parts, folded fields, nested comments,
  quoted pairs, literal parentheses in quoted parameters, RFC 2231
  continuations, repeated declarations and digest defaults.
- [x] Verify incomplete syntax and ambiguous input preserve evidence
  and neighbours. Check `has_defects`, category, part, occurrence, raw
  value and reason. A valid comment alone generates no diagnostic.
- [x] Verify prebuilt caller trees remain unchanged. Preserve existing
  byte boundaries, transfer decoding, serialization limits, epilogue
  recovery and attached containers. No global header rewriting.
- [x] Bound work with deterministic tests for input length and nesting.
  Document intentional differences and recovery limits.

## Verification

Run the new reproductions plus
`uv run pytest tests/test_advisory_mails.py tests/test_transfer_encoding.py tests/test_message_structure.py`
and the boundary, inline, epilogue, parameter and corpus suites.
Review each changed output against ticket 01 and record the full
[acceptance results](../spec.md#acceptance-and-compatibility).

## Local evidence

- Parent `57b351234d15ea3660245f32a822f2b1891d41dc`, CPython 3.13.2,
  `src/mailparser/__init__.py`. Before implementation
  `PYTHONPATH=src .venv/bin/python -m pytest -o addopts= -q tests/test_media_types.py --tb=line`
  failed all 44 initial public checks. The first two reproductions
  observed zero attachments instead of one and an empty HTML list
  instead of the expected single body. The same checks pass with the
  change. The initial file had 52 passing tests including cost and cache
  checks added during implementation.
- Adding the three files named above, `tests/test_boundary*.py`,
  `tests/test_inline_body.py`, `tests/test_epilogue.py`,
  `tests/test_rfc2231_parameter_recovery.py`, `tests/test_corpus_regression.py`,
  `tests/test_mime_unicode_metadata.py` and `tests/test_header_object_values.py`
  passed 820 tests without skips. All 69 corpus fingerprints still match.
- An initial fallback for damaged subtypes failed
  `test_defect_key_with_a_lone_surrogate_encodes`. The string route in
  `test_malformed_multipart_subtype_preserves_children` also confirmed
  that the parent preserved the children but lacked the subtype
  diagnostic. The correction retains both children and the original
  defect key, while adding the specific diagnostic. The new file plus
  parser guards, JSON payload and baseline compatibility cases passed
  520 tests.
- Compared the exported parent and candidate on string, bytes, file,
  text stream and binary stream. For each fixture below the five routes
  agree, including full and partial JSON. CLI stdin with `-j` and
  `--mime-tree` agrees with the corresponding API result. The original
  fields and header views remain distinct from the effective types.

| Test and fixture                                            | Observed change on every route                                                                                                                                                                                               |
| ----------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `test_commented_mixed_with_attachment`                      | One unclassified body becomes a mixed container with a plain sibling and attachment 0. Both JSON views now contain the plain body and attachment. The decoded payload and written file both contain the two original octets. |
| `test_commented_html_leaf`                                  | The first child becomes `text/html`. The unclassified text moves to `text_html` once. The joined body and both JSON views stay unchanged.                                                                                    |
| `test_media_type_controls`, plain                           | The leaf becomes `text/plain` with its text in `text_plain` instead of `text_not_managed`. The joined body and both JSON views stay unchanged.                                                                               |
| `test_media_type_controls`, leading comment on alternative  | One unclassified body becomes an alternative container with HTML and plain children. Both JSON views now show their joined body.                                                                                             |
| `test_media_type_controls`, trailing comment on alternative | Only the effective root type changes to `multipart/alternative`.                                                                                                                                                             |

## Interpretation and limits

- RFC 5322 §§2.2.3, 3.2.1–4, 4 and 5, RFC 2045 §§1, 5–7 and verified
  errata 512 and 2586, RFC 2046 §§5.1–5.2, RFC 2183 §2 and RFC 2231
  §§3–4 informed the checks. The feed parser, metadata readers and
  generator share the first declared type and ignore comments between
  tokens. Quoted parameters retain literal parentheses. Tests include
  obsolete folding and quoted pairs and preserve transfer decoding,
  boundary octets, attached message serialization and epilogue evidence.
- Invalid token fragments fall back to plain text. An unambiguous
  multipart with a damaged subtype keeps its declared boundary and
  unknown subtype. The existing empty subtype recovery stays in place.
  A complete type before an unfinished
  comment can still be read. When a split token invalidates an RFC 2231
  section, exclude that continuation family from interpretation.
  Retain its complete declaration and independent parameters. Each malformed or repeated declaration retains
  its occurrence and raw evidence in `MimeHeaderDefect`. A prebuilt
  tree missing a container keeps the opaque payload and the existing
  boundary defect or an `incomplete-container` diagnostic.
- The scanner walks adjacent and nested comments iteratively. Tests
  charge input and character visits and verify cache invalidation
  after header edits. The existing parameter splitter and its limits
  remain in place. Combined review and CI evidence belong to
  [07](07-acceptance.md).

## Review regressions

On CPython 3.13.2 the focused command above exposed two regressions
in the intermediate implementation. Both now have permanent checks.

- `test_empty_subtype_and_parameter_comment_are_both_reported` saw
  only the unclosed comment. The result now contains both that reason
  and the parent's empty subtype, with a single copy of the field.
- `test_split_continuation_does_not_create_new_boundary` observed a
  shortened delimiter or a join across a discarded section. Both
  variants now have no selected delimiter. The original declaration,
  filename, charset and payload survive.
