# 05 Document migration and verify the release candidate

- Type: task
- Status: local verification, hosted CI pending
- Blocked by: [04](04-wrapper.md)
- Model: `gpt-6.3-astra`
- Thinking: `xhigh`

## What to build

Update the README API table, trust guidance, docstrings and release notes together.
Follow the [verification requirements](../spec.md#delivery-and-verification).

## Acceptance

- [x] Show offline and SMTP examples checked against the public API, including consistent
  private peer with null ip.
- [x] Explain same-delivery binding, proxy limitations, hostname migration and why mismatch
  alone proves no intent.
- [x] Run the full local suite and pre-commit.
- [ ] Verify hosted CI on the published revision.
- [x] Record RFC review, security review and compatibility deltas. Keep disclosure coordination
  private and separate from release.

## Local verification

Working tree against `4b9a0c266a84726a8db1cc453681ffda5855d7cc`.
See [baseline changes](01-baseline.md#baseline-and-migration-results).
The README example ran against src/mailparser. The CLI help matches
the migration note. No release, remote CI or SMTP integration was run.

On Python 3.13.2, `uv run pytest -q` passed 3,918 tests with one
skip (msgconvert unavailable). A Punycode timing assertion failed
during an earlier concurrent run. All ten timing cases passed alone
and the final full run passed without changing the timing thresholds.
Run `uv run pre-commit run --files` on all changed and new files.

For each installed Python from 3.9 through 3.15, 404 tests passed.

```sh
PYTHONPATH=src uv run --no-project --python "$version" --with pytest \
  python -m pytest -q -o addopts= tests/test_sender_ip_evidence.py \
  tests/test_sender_address_ambiguity.py tests/test_received_lexical.py \
  tests/test_utf8_header_views.py
```

## Assessment context

Changed code review on 2027-01-02. Checked stored field folding, current
and obsolete trace syntax, comment-only traces, IPv4 and IPv6 literals,
ambiguous peers and preservation of surrounding fields. The model
compares one observation without storing it. The defensive review checked
indexed access, retained diagnostics, logging and unchanged network,
archive and XML boundaries. Resource review was static. No live mail
or exploitation tests were performed. MIME and originator parsing
were outside the change.

Reviewed [RFC 5322](https://www.rfc-editor.org/info/rfc5322) sections
2.2.3, 3.6.7, 4.5.7 and 5 including verified erratum
[3979](https://www.rfc-editor.org/errata/eid3979), and
[RFC 5321](https://www.rfc-editor.org/info/rfc5321) sections 4.1.2,
4.1.3 and 4.4 with verified errata 2578 and 1683.
Updates 6854 and 7504 concern originator fields and reply codes.
Held errata 5867 and 3447 were not treated as normative corrections.

Review corrections cover dotted IPv6 tails shared by diagnostics and
evidence, out-of-range decimal octets and IPv6 site-local eligibility.
Four regression cases failed before correction and passed afterwards.
No confirmed RFC parsing issues were found in the examined scope.
