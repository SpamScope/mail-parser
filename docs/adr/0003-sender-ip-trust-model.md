# 0003 Compare sender IP evidence at a single SMTP receiver

Status: implemented locally for the proposed 4.21.0 release.

A receiving MTA can record its TCP peer. An EML reader sees a claim about
that peer. The caller knows whether the file and a connection record belong
to the same delivery. Even a matching hostname cannot establish that fact.

## Decision

Keep the complete trace available for analysis. Use one decision procedure
for the [evidence API and the existing method](../features/sender-ip-evidence/spec.md).
Limit attribution to the newest Received occurrence and require its structural
receiver to match the configured server. Compare a caller's observation only
when the caller binds it to this transaction at that receiver.

A private peer can be compared like any other peer. Its address supplies
no authority to continue upstream. At an internal relay the useful answer
may be a consistent private peer and no public attribution. A deployment
that needs the Internet edge should capture the evidence at that edge.

## Consequences

The existing method retains its signature and may return None more often.
Offline results carry no authentication guarantee. An observation changes
the assessment for one call only. Disagreement warrants investigation and
does not establish intent. Supporting more hops would require an explicit
mapping from each receiver to independent delivery records. Defer that
extension until a consumer supplies such a contract.
