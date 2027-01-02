# Sender IP evidence

- Status: implemented locally, hosted CI pending
- Target: 4.21.0
- Decision: [ADR 0003](../../adr/0003-sender-ip-trust-model.md)
- Recommended implementation model: `gpt-6.3-astra`, thinking `xhigh`

An analyst needs to explain which peer a receiver recorded and whether
that agrees with a separate observation. Preserve all [original evidence](../../../GLOSSARY.md)
and preserve diagnostics across calls. Keep private reports, samples and triage details
out of commits and public tickets under [SECURITY.md](../../../SECURITY.md).

## Public contract

`MailParser.get_sender_ip_evidence(trusted_server, *, observed_peer_ip=None)`
returns a fresh JSON-compatible dict. All keys are present. For example,
a delivery from an internal relay can yield the following result.

```json
{
  "ip": null,
  "status": "consistent",
  "observed_peer_ip": "10.0.0.5",
  "evidence": {
    "header": "received",
    "occurrence": 0,
    "clause": "from",
    "receiving_server": "mx.example.com",
    "raw": "from relay.example.com ([10.0.0.5]) by mx.example.com; Tue, 1 Jul 2025 10:00:00 +0000"
  },
  "candidates": ["10.0.0.5"],
  "reasons": ["non-public-peer"]
}
```

- `ip` is the selected public peer or null. Read it with `status`.
  Only consistent and unverified results can select a peer. An offline
  selection is a claim suitable for inspection. Never use it alone for access control.
- `candidates` lists distinct valid IPs in first-seen order from the
  selected occurrence's structural from clause, including private IPs.
  Retain conflicting candidates even when the existing helper returns an
  empty selection. Preserve rejected text in `raw`. An observation never
  adds a candidate or breaks a tie.
- `evidence` is null without a Received field. Otherwise keep its zero-based
  wire occurrence and original stored field value (including folds, without
  the field name). Use the existing lossless escaped text convention for
  lone surrogates. Use null for an unavailable clause or receiver.
  Treat raw text as sensitive untrusted data. Do not log it.
- `observed_peer_ip` is the canonical caller value or null. The caller
  must bind it to the same delivery and receiving socket independently
  of the EML. Omit it if that binding is unknown. A bare IP cannot reveal
  a wrong transaction, a proxy or a different observation point.
- `reasons` contains the decision code below, if any, followed by
  `non-public-peer` for a unique comparable non-public peer. No duplicates.

## Selection and comparison

Accept a complete ASCII DNS hostname (including A-labels), compare whole
labels case-insensitively and ignore one final root dot. Reject empty labels,
wildcards, suffix selectors and invalid DNS host syntax. Accept a bare
IPv4 or IPv6 observation without zone, brackets, port or CIDR. Wrong argument
types raise TypeError and invalid strings raise ValueError in the new API.
Malformed message data must yield a result.

Read only occurrence zero from the indexed trace, in original wire order.
Reuse the context-aware Received scanner and existing HELO exclusions.
Require one structural by receiver identifying the configured host.
A hostname match establishes comparability only. Never search older fields
for a better match. Leave every hop accessible through the existing views.

Compare parsed address values with stdlib ipaddress, canonicalize to
strings, and keep IPv4 and IPv6 distinct. A public selection requires global
unicast (exclude multicast, unspecified, loopback, reserved, link-local and
private addresses). Classify IPv4-mapped IPv6 by its embedded IPv4 for
eligibility. Record supported-runtime classification differences in tests.

Apply the first applicable row. A is a unique valid peer. B is different.
The public column is null for every non-public A.

| Condition                                        | Status         | Public ip | Reason              |
| ------------------------------------------------ | -------------- | --------- | ------------------- |
| No message or no Received                        | missing        | null      | no-received         |
| Receiver missing or not unique                   | not-comparable | null      | unresolved-receiver |
| Receiver differs from configured server          | not-comparable | null      | different-receiver  |
| Conflicting peers or uncertain clause boundaries | ambiguous      | null      | ambiguous-peer      |
| Invalid peer token prevents selection            | ambiguous      | null      | invalid-peer        |
| No peer evidence                                 | missing        | null      | no-peer             |
| A with no observation                            | unverified     | A         | no-observation      |
| A observed as B                                  | mismatch       | null      | peer-mismatch       |
| A observed as A                                  | consistent     | A         | none                |

The final row has no decision code. Agreement concerns one peer only.
Disagreement does not establish tampering. A comparison outcome alone
must never set `has_defects` or change `received_header_defects`.

## Legacy projection

Keep `get_server_ipaddress(trust)` callable positionally and by keyword.
For valid configuration return exactly
`self.get_sender_ip_evidence(trusted_server=trust)["ip"]`.
Keep None for blank trust and return None for unsupported string selectors.
Validate selectors in one place. Document the intentional narrowing from
substring selectors (including the existing `.example` test), older relay
selection and non-public results. Retain the UTF-8 test's original
header-view assertions and add an exact receiver control.

The scanner preserves the address family of dotted IPv6 literals in
both diagnostics and evidence. This corrects ambiguous-sender-address
when equivalent IPv6 spellings repeat or IPv4 and mapped IPv6 coexist.
The observation itself never contributes to a defect.

No new CLI flags, automatic lookup, DNS, message mutation or persistence
of transport metadata. Keep mail, mail_json, received, received_raw and
literal header lookup unchanged by evidence calls. No scoring or inferred upstream identity.

## Delivery and verification

1. [Baseline and migration cases](issues/01-baseline.md)
1. [Preserve hop evidence](issues/02-hop-evidence.md)
1. [Compare the observed peer](issues/03-comparison.md)
1. [Project the legacy result](issues/04-wrapper.md)
1. [Document and verify](issues/05-acceptance.md)

Follow [AGENTS.md](../../../AGENTS.md) for each change. Review
[RFC 5322](https://www.rfc-editor.org/info/rfc5322/) sections 2, 3.6.7,
4.5.7 and 5, applicable errata and updates, and
[RFC 5321 section 4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4).
Distinguish current syntax, obsolete receiver syntax and damaged input.
The comparison policy is a library decision. The standards do not
authenticate stored trace fields.
