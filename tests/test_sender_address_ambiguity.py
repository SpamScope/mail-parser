"""The ``from`` clause of a trusted hop names one sender address, or none.

A receiving server writes text the sender chose next to the address it
found: the authenticated user, the name of a certificate, an ident
reply after it, a HELO name or a reverse name before it. The clause is
attributed only when every address it names is the same one.
"""

import sys
from ipaddress import ip_address

import pytest
from work_budget import bounded_text_work

import mailparser
from mailparser import received, utils
from mailparser.const import IPV4_TOKEN_RE, IPV6_TOKEN_RE, REGXIP
from mailparser.utils import SenderAddresses, from_clause_addresses

DATE = "Thu, 01 Oct 2026 12:00:00 +0000"
SERVER = "45.33.32.156"
OLDER = f"from forged.example ([9.9.9.9]) by mx.example; {DATE}"
_AMBIGUOUS = {
    "reason": "ambiguous-sender-address",
    "recovered": False,
    "header": "received",
    "occurrence": 0,
}


def _wire(*received):
    """Return a message with the given trace headers, newest first."""
    return (
        "".join(f"Received: {value}\r\n" for value in received)
        + "Subject: intact\r\n\r\nbody"
    )


def _mail(origin, *, older=OLDER):
    """Parse a trusted hop with ``origin`` above a hop the sender wrote."""
    hop = f"from {origin} by mx.example with ESMTP id 4Xk1; {DATE}"
    return mailparser.parse_from_bytes(_wire(hop, older).encode())


@pytest.mark.parametrize(
    "origin",
    [
        # Postfix: the SASL user and the certificate name follow the
        # address the server found
        f"helo.example (rdns.example [{SERVER}])"
        " (Authenticated sender: 8.8.8.8)",
        f"helo.example (rdns.example [{SERVER}])"
        " (Authenticated sender: user@[8.8.8.8])",
        f"helo.example (rdns.example [{SERVER}])"
        " (using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits))"
        ' (Client CN "8.8.8.8", Issuer "ca" (verified OK))',
        # Courier
        f"helo.example (rdns.example [{SERVER}]) (AUTH: LOGIN 8.8.8.8)",
        # Exim without a HELO marker: the ident reply
        f"helo.example ([{SERVER}] ident=8.8.8.8)",
        f"helo.example ([{SERVER}]:45321 ident=[IPv6:2001:4860:4860::8888])",
        # a private one would send the walk on to the forged hop
        f"helo.example (rdns.example [{SERVER}])"
        " (Authenticated sender: 10.0.0.1)",
        f"helo.example ({SERVER}) (8.8.8.8)",
    ],
)
def test_identity_text_after_the_server_address_is_ambiguous(origin):
    """An address in text the sender chose is never the sender IP."""
    mail = _mail(origin)

    assert mail.get_server_ipaddress("mx.example") is None
    assert mail.has_defects is True
    defect = mail.received_header_defects[0]
    assert {key: defect[key] for key in _AMBIGUOUS} == _AMBIGUOUS
    assert (
        defect["raw"]
        == f"from {origin} by mx.example with ESMTP id 4Xk1; {DATE}"
    )
    assert len(mail.received_header_defects) == 1
    # the evidence stays whole, and so does the neighbouring hop
    assert mail.received[-1]["from"] == origin
    assert mail.received[-1]["by"] == "mx.example"
    assert mail.received[0]["from"] == "forged.example ([9.9.9.9])"


@pytest.mark.parametrize(
    "origin",
    [
        # a HELO name with a comment in it, recorded as it is
        f"evil.example (8.8.8.8) (unknown [{SERVER}])",
        f"evil.example (rdns.example [8.8.8.8]) (unknown [{SERVER}])",
        # the reverse name and the ident user come first
        f"helo.example (8.8.8.8 [{SERVER}] (may be forged))",
        f"helo.example (8.8.8.8@rdns.example [{SERVER}])",
        # a HELO word before a literal is a marker or a host named so
        f"unknown (HELO [192.168.1.2]) ({SERVER})",
        f"unknown (EHLO [8.8.8.8]) ({SERVER})",
    ],
)
def test_identity_text_before_the_server_address_is_ambiguous(origin):
    """Position does not tell the two authors apart: no first, no last."""
    mail = _mail(origin)

    assert mail.get_server_ipaddress("mx.example") is None
    assert [d["reason"] for d in mail.received_header_defects] == [
        "ambiguous-sender-address"
    ]
    assert mail.received[-1]["from"] == origin


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        (f"helo.example (rdns.example [{SERVER}])", SERVER),
        (
            f"helo.example (rdns.example [{SERVER}])"
            " (using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384"
            " (256/256 bits)) (Client did not present a certificate)"
            " (Authenticated sender: user@sender.example)",
            SERVER,
        ),
        # one address, named more than once
        (f"{SERVER} (EHLO helo.example) ({SERVER})", SERVER),
        (f"helo.example ({SERVER}) (rdns.example [{SERVER}])", SERVER),
        (f"unknown (HELO [{SERVER}]) ({SERVER})", SERVER),
        (f"helo.example ([{SERVER}] ident={SERVER})", SERVER),
        # Equivalent addresses project to one canonical value.
        (
            "helo.example ([IPv6:2600:3c01::1]) ([2600:3C01:0::1])",
            "2600:3c01::1",
        ),
        (
            "helo.example (softdnserr [::ffff:45.33.32.156])",
            str(ip_address("::ffff:45.33.32.156")),
        ),
        (f"helo.example (HELO helo.example) (user@{SERVER})", SERVER),
        ("helo.example (Authenticated sender: user@sender.example)", None),
    ],
)
def test_clause_that_names_one_address_is_attributed(origin, expected):
    """The layouts of the servers keep their address and report nothing."""
    mail = _mail(origin)

    assert mail.get_server_ipaddress("mx.example") == expected
    assert mail.received_header_defects == []
    assert mail.has_defects is False


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        # reverse names that hold the address, or the address reversed
        (
            "helo.example (static.156.32.33.45.clients.your-server.de"
            f" [{SERVER}])",
            SERVER,
        ),
        (f"helo.example (45.33.32.156.dynamic.example [{SERVER}])", SERVER),
        (f"helo.example (host-8.8.8.8.example [{SERVER}])", SERVER),
        (f"helo.example (8.8.8.8.evil.example [{SERVER}])", SERVER),
        (f"helo.example (8.8.8.8. [{SERVER}])", SERVER),
        (f"helo.example (ip8.8.8.8 [{SERVER}])", SERVER),
        (f"helo.example (1.2.3.4.5 [{SERVER}])", SERVER),
        (f"helo.example (2001:db8::1:x [{SERVER}])", SERVER),
        (
            f"helo.example (rdns.example [{SERVER}])"
            " (Authenticated sender: user@8.8.8.8.evil.example)",
            SERVER,
        ),
        # a name alone is no address either
        ("helo.example (8.8.8.8.evil.example)", None),
        ("8.8.8.8.evil.example (helo=x)", None),
    ],
)
def test_address_inside_a_name_is_no_address(origin, expected):
    """A name that holds the text of an address stays a name."""
    mail = _mail(origin)

    assert mail.get_server_ipaddress("mx.example") == expected
    assert mail.received_header_defects == []


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        (f"{SERVER} (EHLO 192.168.1.2) ({SERVER})", SERVER),
        (f"unknown (EHLO 8.8.8.8) ({SERVER})", SERVER),
        (f"unknown (ehlo=8.8.8.8) ({SERVER})", SERVER),
        (f"helo.example ([{SERVER}] EHLO 8.8.8.8)", SERVER),
        # a host named "ehlo" in front of the address the server found
        (f"8.8.8.8 (ehlo [{SERVER}])", SERVER),
        ("unknown (EHLO 8.8.8.8)", None),
    ],
)
def test_ehlo_marker_excludes_its_argument(origin, expected):
    """The name after EHLO is the sender's, as the one after HELO."""
    mail = _mail(origin)

    assert mail.get_server_ipaddress("mx.example") == expected
    assert mail.received_header_defects == []


@pytest.mark.parametrize(
    "parse", [mailparser.parse_from_string, mailparser.parse_from_bytes]
)
@pytest.mark.parametrize(
    "digits",
    [
        "\u0668.\u0668.\u0668.\u0668",
        "\uff18.\uff18.\uff18.\uff18",
        "8.8.8.\u0668",
    ],
)
def test_digits_of_another_script_are_no_address(parse, digits):
    """RFC 5321 section 4.1.3 builds an address from ASCII digits."""
    assert REGXIP.fullmatch(digits) is None
    hop = f"from helo.example (rdns.example [{digits}]) by mx.example; {DATE}"
    wire = _wire(hop, OLDER)
    mail = parse(
        wire if parse is mailparser.parse_from_string else wire.encode()
    )

    # no address on the trusted hop: the walk ends there
    assert mail.get_server_ipaddress("mx.example") is None
    assert [d["reason"] for d in mail.received_header_defects] in (
        [],
        ["invalid-utf8"],
    )


@pytest.mark.skipif(
    sys.version_info < (3, 9, 5),
    reason="ipaddress accepts a leading zero before Python 3.9.5",
)
def test_candidate_that_is_no_address_ends_the_walk():
    """An invalid address never authorizes selecting another hop."""
    mail = _mail("helo.example (rdns.example [01.2.3.4])")

    assert mail.get_server_ipaddress("mx.example") is None
    assert mail.received_header_defects == []


@pytest.mark.parametrize("receiver", ["mx.example", "MX.Example."])
@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("", None),
        (f"from relay.example ([{SERVER}]) by mx.example; {DATE}", SERVER),
    ],
)
def test_legacy_projection_repeated_reads(receiver, header, expected):
    """Both argument styles return the selected offline peer."""
    mail = mailparser.parse_from_string(_wire(header) if header else _wire())
    for _ in range(2):
        evidence = mail.get_sender_ip_evidence(receiver)
        assert evidence["ip"] == expected
        assert mail.get_server_ipaddress(receiver) == evidence["ip"]
        assert mail.get_server_ipaddress(trust=receiver) == evidence["ip"]


def test_missing_candidate_stops_at_the_first_hop():
    """The older address cannot replace a missing peer."""
    assert _mail("helo.example").get_server_ipaddress("mx.example") is None


def test_private_address_stops_at_the_first_hop():
    """Keep the internal peer available without public attribution."""
    older = f"from helo.example ([{SERVER}]) by mx.example; {DATE}"
    mail = _mail("relay.internal (relay.internal [10.0.0.5])", older=older)

    assert mail.get_server_ipaddress("mx.example") is None
    evidence = mail.get_sender_ip_evidence("mx.example")
    assert evidence["candidates"] == ["10.0.0.5"]
    assert evidence["ip"] is None


def test_attribution_reads_the_text_the_parse_read():
    """NFC joins ``=`` and U+0338 into another character: the marker of
    the stored text must stay a marker when the address is attributed."""
    origin = f"helo.example ([{SERVER}] helo=\u03388.8.8.8)"
    hop = f"from {origin} by mx.example; {DATE}"
    mail = mailparser.parse_from_string(_wire(hop, OLDER))

    assert mail.get_server_ipaddress("mx.example") == SERVER
    assert mail.received_header_defects == []


@pytest.mark.parametrize(
    "parse", [mailparser.parse_from_string, mailparser.parse_from_bytes]
)
def test_octet_outside_ascii_is_no_name_character(parse):
    """The bytes entry point indexes it as U+FFFD, the str one as a
    letter: both readings, and the parse, must agree on the clause."""
    hop = (
        f"from helo.example (r\u00e98.8.8.8 [{SERVER}]) by mx.example; {DATE}"
    )
    wire = _wire(hop, OLDER)
    mail = parse(
        wire if parse is mailparser.parse_from_string else wire.encode()
    )

    assert mail.get_server_ipaddress("mx.example") is None
    assert [d["reason"] for d in mail.received_header_defects] == [
        "ambiguous-sender-address"
    ]


def test_receiver_requires_ascii_dns_name():
    """Unicode normalization cannot make a selector an ASCII hostname."""
    hop = f"from helo.example ([{SERVER}]) by mx.cafe\u0301.example; {DATE}"
    mail = mailparser.parse_from_string(_wire(hop))

    assert mail.get_server_ipaddress("mx.caf\u00e9.example") is None


@pytest.mark.parametrize(
    ("clause", "expected"),
    [
        ("", SenderAddresses([], False)),
        ("helo.example", SenderAddresses([], False)),
        (f"helo.example ([{SERVER}])", SenderAddresses([SERVER], False)),
        (
            f"helo.example ({SERVER}) ([{SERVER}])",
            SenderAddresses([SERVER, SERVER], False),
        ),
        (f"helo.example ([{SERVER}]) (8.8.8.8)", SenderAddresses([], True)),
        # the first token is the HELO name, never a second address
        (f"[8.8.8.8] ([{SERVER}])", SenderAddresses([SERVER], False)),
        (f"[{SERVER}] (helo=x)", SenderAddresses([SERVER], False)),
    ],
)
def test_from_clause_addresses(clause, expected):
    """The helper says what the clause names and whether it is ambiguous."""
    assert from_clause_addresses(clause) == expected


def test_only_the_ambiguous_hop_is_reported():
    """Each hop carries its own occurrence; its neighbours report nothing."""
    clean = f"from a.example (a.example [{SERVER}]) by mx.example; {DATE}"
    doubt = (
        f"from b.example (b.example [{SERVER}])"
        f" (Authenticated sender: 8.8.8.8) by mx.example; {DATE}"
    )
    mail = mailparser.parse_from_bytes(_wire(clean, doubt, clean).encode())

    assert [
        (d["reason"], d["occurrence"], d["raw"])
        for d in mail.received_header_defects
    ] == [("ambiguous-sender-address", 1, doubt)]
    assert [hop["by"] for hop in mail.received] == ["mx.example"] * 3
    # the hop above it is trusted and names one address
    assert mail.get_server_ipaddress("mx.example") == SERVER


def test_hops_are_scanned_within_the_parse_budget():
    """Every hop is examined once more at parse time, in linear work."""
    hop = (
        f"from helo.example (rdns.example [{SERVER}]) (8.8.8.8)"
        f" by mx.example; {DATE}"
    )
    raw = _wire(*[hop] * 400)

    names = ("split_received", "helo_argument_spans")
    with bounded_text_work(utils, names, len(raw)):
        mail = mailparser.parse_from_string(raw)

    assert len(mail.received_header_defects) == 400


def test_many_distinct_addresses_are_compared_in_linear_work():
    """An attacker-sized clause is one scan and one set of addresses."""
    count = 20000
    origin = "helo.example " + " ".join(
        f"({index >> 8 & 255}.{index & 255}.1.1)" for index in range(count)
    )

    with bounded_text_work(utils, ("group_spans",), len(origin)):
        assert from_clause_addresses(origin) == SenderAddresses([], True)


@pytest.mark.parametrize("marker", ["helo=x", "ehlo=x", "HELO=x"])
@pytest.mark.parametrize("name", ["8.8.8.8", "10.0.0.1"])
def test_bare_first_token_is_never_the_sender_address(marker, name):
    """qmail writes the reverse name first and ``(ident@ip)`` last: an
    ident reply that reads as a HELO marker hides the address the server
    found, and the name the sender chose must not take its place. A
    private one would send the walk on to the forged hop."""
    mail = _mail(f"{name} (HELO helo.example) ({marker}@{SERVER})")

    assert mail.get_server_ipaddress("mx.example") is None


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        (f"[{SERVER}] (helo=helo.example)", SERVER),
        (f"[{SERVER}]:45321 (helo=helo.example)", SERVER),
        (f"[{SERVER}] (port=45321 helo=helo.example)", SERVER),
        (f"[{SERVER}] (account a@b.example HELO helo.example)", SERVER),
        ("[IPv6:2600:3c01::1] (helo=helo.example)", "2600:3c01::1"),
        # no literal that is the whole token
        (f"{SERVER} (helo=helo.example)", None),
        (f"[{SERVER}]x (helo=helo.example)", None),
        (f"[{SERVER}]:x (helo=helo.example)", None),
        (f"x[{SERVER}] (helo=helo.example)", None),
        (f"[{SERVER}],[8.8.8.8] (helo=helo.example)", None),
    ],
)
def test_first_token_is_the_address_only_as_a_literal(origin, expected):
    """Exim and CommuniGate write ``[ip]`` there, with nothing around."""
    mail = _mail(origin)

    assert mail.get_server_ipaddress("mx.example") == expected
    assert mail.received_header_defects == []


def test_empty_helo_argument_is_a_marker():
    """qmail writes ``(HELO )`` for a client that gave no name."""
    mail = _mail("unknown (HELO ) (185.137.84.106)")
    assert mail.get_server_ipaddress("mx.example") == "185.137.84.106"
    assert mail.received_header_defects == []

    mail = _mail(f"[{SERVER}] (account 8.8.8.8 HELO )")
    assert mail.get_server_ipaddress("mx.example") is None
    assert [d["reason"] for d in mail.received_header_defects] == [
        "ambiguous-sender-address"
    ]


@pytest.mark.parametrize(
    ("origin", "expected", "reasons"),
    [
        # U+0131 matches "i" when a pattern ignores case without re.ASCII
        (
            f"helo.example (rdns.example [{SERVER}])"
            " (\u0131Pv6:2001:4860:4860::8888)",
            SERVER,
            [],
        ),
        (
            f"helo.example (rdns.example [{SERVER}]) w\u0131th (8.8.8.8)",
            None,
            ["ambiguous-sender-address"],
        ),
    ],
)
def test_both_entry_points_read_one_clause(origin, expected, reasons):
    """The keywords and the tag are ASCII: a str and the same octets give
    one address and one list of defects."""
    hop = f"from {origin} by mx.example; {DATE}"
    wire = _wire(hop, OLDER)

    for mail in (
        mailparser.parse_from_string(wire),
        mailparser.parse_from_bytes(wire.encode()),
    ):
        assert mail.get_server_ipaddress("mx.example") == expected
        assert [d["reason"] for d in mail.received_header_defects] == reasons


@pytest.mark.parametrize(
    "unit",
    [
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff: ",
        "1111:2222:3333:4444:5555:6666:7777x ",
        "1.1.1.",
        "a:",
    ],
)
def test_runs_of_address_text_start_one_match_per_token(unit):
    """The scan of every hop does not try each offset of a long token."""
    text = unit * 2000
    tokens = len(text.split())

    for pattern in (IPV4_TOKEN_RE, IPV6_TOKEN_RE):
        assert sum(1 for _ in pattern.finditer(text)) <= tokens
    assert from_clause_addresses(f"helo.example ({text})").addresses == []


@pytest.mark.parametrize(
    ("text", "found"),
    [
        (f"[{SERVER}]", [SERVER]),
        (f"user@{SERVER}", [SERVER]),
        (f"ident={SERVER}", [SERVER]),
        # the caller drops the second: a name character follows it
        (f"::ffff:{SERVER}", [f"::ffff:{SERVER}", "::ffff:45"]),
        (f"x{SERVER}", []),
        (f"host-{SERVER}", []),
        (f"4.3.2.1.{SERVER}", ["4.3.2.1"]),
        ("[2600:3c01::1]", ["2600:3c01::1"]),
        ("x:2600:3c01::1", []),
        ("1:2600:3c01::1:x", ["1:2600:3c01::1"]),
    ],
)
def test_token_patterns_start_after_no_name_character(text, found):
    """What follows the match is checked by the caller."""
    matches = [
        match.group()
        for pattern in (IPV4_TOKEN_RE, IPV6_TOKEN_RE)
        for match in pattern.finditer(text)
    ]

    assert matches == found


_TAIL = "by mx.example (Postfix) with ESMTP id 4Xk1"


@pytest.mark.parametrize(
    "hop",
    [
        # a quote in the HELO name, closed by the recipient
        f'from [8.8.8.8] (helo=x) " (rdns.example [{SERVER}]) {_TAIL}'
        ' for <user+"@mx.example>',
        f'from [10.0.0.1] (helo=x) " (rdns.example [{SERVER}]) {_TAIL}'
        ' for <user+"@mx.example>',
        f'from [8.8.8.8] (HELO ) " (rdns.example [{SERVER}]) {_TAIL}'
        ' for <user+"@mx.example>',
        # a comment left open in the HELO name
        f"from [8.8.8.8] (helo=x (rdns.example [{SERVER}]) {_TAIL}"
        " for <user+)@mx.example>",
        f"from [8.8.8.8] (helo=x (rdns.example [{SERVER}])"
        f" (Authenticated sender: a)) {_TAIL}",
        f"from [8.8.8.8] (helo=x) (helo=y (rdns.example [{SERVER}])) {_TAIL}",
        f"from [8.8.8.8] (helo=x) x {_TAIL}",
    ],
)
@pytest.mark.parametrize(
    "parse", [mailparser.parse_from_string, mailparser.parse_from_bytes]
)
def test_literal_of_the_sender_is_no_address_beside_other_text(parse, hop):
    """The first token is the address in ``[ip] (text)`` and nowhere
    else: a HELO name that hides the comment of the server in a quoted
    string or in its own comment leaves more than that."""
    wire = _wire(f"{hop}; {DATE}", OLDER)
    mail = parse(
        wire if parse is mailparser.parse_from_string else wire.encode()
    )

    assert mail.get_server_ipaddress("mx.example") is None


@pytest.mark.parametrize(
    "stamp",
    [
        "2024-01-01 00:00:00.123456789 +0000 UTC m=+1.1",
        "\u0662\u0660\u0662\u0664-\u0660\u0661-\u0660\u0661"
        " \u0660\u0660:\u0660\u0660:\u0660\u0660.123456789"
        " +0000 UTC m=+1.1",
    ],
)
def test_date_without_separator_ends_the_header(stamp):
    """A SendGrid date in the middle is text of its clause: it does not
    cut off the comment of the server that follows it."""
    hop = (
        f"from [8.8.8.8] (helo=x) {stamp} (rdns.example [{SERVER}])"
        " by mx.example with SMTP id 4Xk1"
    )
    wire = _wire(hop, OLDER)

    for mail in (
        mailparser.parse_from_string(wire),
        mailparser.parse_from_bytes(wire.encode()),
    ):
        assert mail.get_server_ipaddress("mx.example") == SERVER
        assert "date" not in mail.received[-1]


def test_date_without_separator_is_still_read_at_the_end():
    """The layout SendGrid writes keeps its date."""
    stamp = "2024-01-01 00:00:00.123456789 +0000 UTC"
    hop = f"from helo.example by mx.example with SMTP id 4Xk1 {stamp} m=+1.1"
    mail = mailparser.parse_from_string(_wire(hop))

    assert mail.received[0]["date"] == stamp
    assert mail.received[0]["by"] == "mx.example"


def test_address_before_a_tag_is_part_of_a_name():
    """The tag is blanked for the scan, not for the name test."""
    mail = _mail(f"helo.example (rdns.example [{SERVER}]) (8.8.8.8IPv6:)")

    assert mail.get_server_ipaddress("mx.example") == SERVER
    assert mail.received_header_defects == []


@pytest.mark.parametrize("keyword", ["by", "via", "with", "id", "for", "from"])
@pytest.mark.parametrize(
    "name",
    [
        "x ([8.8.8.8])",
        "x (8.8.8.8)",
        "[8.8.8.8] (helo=x)",
        # a private one would send the walk on to the forged hop
        "x ([10.0.0.1])",
        "[10.0.0.1] (helo=x)",
    ],
)
@pytest.mark.parametrize(
    "parse", [mailparser.parse_from_string, mailparser.parse_from_bytes]
)
def test_keyword_in_the_helo_name_does_not_end_the_clause(
    parse, name, keyword
):
    """A HELO name of several words, recorded as it is, holds a keyword:
    the clause would end before the comment of the server. It is read
    only when ``by`` follows it and comes once."""
    hop = (
        f"from {name} {keyword} z (rdns.example [{SERVER}])\r\n {_TAIL}\r\n"
        f" for <u@mx.example>; {DATE}"
    )
    wire = _wire(hop, OLDER)
    mail = parse(
        wire if parse is mailparser.parse_from_string else wire.encode()
    )

    assert mail.get_server_ipaddress("mx.example") is None
    defects = mail.received_header_defects
    assert [(d["reason"], d["occurrence"]) for d in defects] == [
        ("ambiguous-sender-address", 0)
    ]
    assert defects[0]["raw"] == hop
    # the clauses are kept as they were split
    assert mail.received[-1]["from"].startswith(name)
    assert mail.received[0]["from"] == "forged.example ([9.9.9.9])"


@pytest.mark.parametrize(
    ("hop", "expected", "reasons"),
    [
        # IBM writes a second "from" after "for"
        (
            f"from helo.example ([{SERVER}]) by mx.example with ESMTP id 1"
            " for <u@mx.example> from <a@sender.example>",
            SERVER,
            [],
        ),
        (
            f"from helo.example ([{SERVER}]) by mx.example via Frontend"
            " Transport with ESMTP id 1",
            SERVER,
            [],
        ),
        # no address in the clause: nothing to doubt
        ("from helo.example with ESMTP id 1", None, []),
        ("from helo.example by a.example by mx.example", None, []),
        # an address, and no "by" after the clause
        (
            f"from helo.example ([{SERVER}]) with ESMTP id mx.example",
            None,
            ["ambiguous-sender-address"],
        ),
        ("by mx.example with ESMTP id 1", None, []),
    ],
)
def test_clause_is_read_when_one_by_follows_it(hop, expected, reasons):
    """The order of RFC 5321 section 4.4 keeps its address."""
    mail = mailparser.parse_from_string(_wire(f"{hop}; {DATE}"))

    assert mail.get_server_ipaddress("mx.example") == expected
    assert [d["reason"] for d in mail.received_header_defects] == reasons


@pytest.mark.parametrize(
    "clause",
    ["[8.8.8.8](helo=x)", "[8.8.8.8] (helo=x", "(helo=x)", "[", "(", " "],
)
def test_clause_that_is_no_token_and_comment_gives_no_address(clause):
    """Called on a clause of its own, the helper refuses these too."""
    assert from_clause_addresses(clause) == SenderAddresses([], False)


@pytest.mark.parametrize(
    "hop",
    [
        # a quoted string opened after the sender's "by", closed by the
        # recipient: the "by" of the server is inside it
        f'from x ([8.8.8.8]) by z " (rdns.example [{SERVER}]) {_TAIL}'
        ' for <"a\\"b"@mx.example>',
        f'from x ([10.0.0.1]) by z " (rdns.example [{SERVER}]) {_TAIL}'
        ' for <"a\\"b"@mx.example>',
        # the same with a comment
        f"from x ([8.8.8.8]) by z ( (rdns.example [{SERVER}]) {_TAIL}"
        ' for <")\\""@mx.example>',
        f"from x ([8.8.8.8]) by z ( (rdns.example [{SERVER}]) {_TAIL}"
        " for <u)@mx.example>",
        # no keyword in the name: the "by" comes from the recipient
        f'from x ([8.8.8.8]) " (rdns.example [{SERVER}]) {_TAIL}'
        ' for <" by z \\""@mx.example>',
        # the quote hides the comment of the server alone
        f'from x ([8.8.8.8]) " (rdns.example [{SERVER}])'
        f' (Authenticated sender: a"(b) {_TAIL}',
        f'from x ([10.0.0.1]) " (rdns.example [{SERVER}])'
        f' (Authenticated sender: a"(b) {_TAIL}',
        # a HELO marker left open takes the comment of the server in
        f"from x ([8.8.8.8]) (helo=y (rdns.example [{SERVER}])"
        f" (Authenticated sender: a)) {_TAIL}",
        # an address outside every group is one more address
        f"from x 8.8.8.8 (rdns.example [{SERVER}]) {_TAIL}",
    ],
)
@pytest.mark.parametrize(
    "parse", [mailparser.parse_from_string, mailparser.parse_from_bytes]
)
def test_address_of_the_server_cannot_be_hidden(parse, hop):
    """Where a server records the name of the sender as it is, a quoted
    string or a comment opened in it runs over the text the server
    writes next. Every address of the clause counts, whatever encloses
    it, and the ``by`` clause must not hold another ``by``."""
    wire = _wire(f"{hop}; {DATE}", OLDER)
    mail = parse(
        wire if parse is mailparser.parse_from_string else wire.encode()
    )

    assert mail.get_server_ipaddress("mx.example") is None
    assert [
        (d["reason"], d["occurrence"]) for d in mail.received_header_defects
    ] == [("ambiguous-sender-address", 0)]


@pytest.mark.parametrize(
    "hop",
    [
        # Exim writes the envelope sender after "by": its text does not
        # take the address away
        f"from [{SERVER}] (helo=helo.example) by mx.example with esmtp"
        ' (Exim 4.94) (envelope-from <"x 6.6.6.6 by q"@evil.example>)'
        " id 1abc for v@mx.example",
        f"from helo.example (rdns.example [{SERVER}]) {_TAIL}"
        ' for <"a b"@mx.example>',
        f"from rdns.example ([{SERVER}]:4532 helo=[192.168.1.2])"
        " by mx.example with esmtps (TLS1.3) (Exim 4.96) id 1x",
    ],
)
def test_sender_text_after_the_by_clause_changes_nothing(hop):
    """The clauses after ``by`` are not searched for the word."""
    mail = mailparser.parse_from_string(_wire(f"{hop}; {DATE}", OLDER))

    assert mail.get_server_ipaddress("mx.example") == SERVER
    assert mail.received_header_defects == []


@pytest.mark.parametrize(
    ("comment", "argument"),
    [
        ("helo=x", "x"),
        ("HELO  x  y", "x"),
        ("helo= [8.8.8.8] z", "[8.8.8.8]"),
        ("a HELO x(8.8.8.8) z", "x(8.8.8.8)"),
        ("helo= (x)", ""),
        ("HELO ", ""),
        ("helo=", ""),
    ],
)
def test_helo_argument_is_the_one_word_after_the_marker(comment, argument):
    """A comment in its place is no argument."""
    clause = f"h ({comment})"
    arguments = []

    received.helo_argument_spans(clause, utils.group_spans(clause), arguments)

    assert [clause[start:end] for start, end in arguments] == [argument]


@pytest.mark.parametrize(
    "origin",
    [
        # the comment "(y" is left open in the HELO name; the server
        # writes "(helo [ip])" for a client whose reverse name is "helo"
        f"x (8.8.8.8) (y (helo [{SERVER}]) (Authenticated sender: a))",
        f"x (10.0.0.9) (y (helo [{SERVER}]) (Authenticated sender: a))",
        f'x (8.8.8.8) (y (helo [{SERVER}]) (Client CN "a)", Issuer "b")',
        f"x (8.8.8.8) (y (helo [{SERVER}] (may be forged))"
        " (Authenticated sender: a))",
        f"x (8.8.8.8) (y (EHLO [{SERVER}]) (Authenticated sender: a))",
        f"x (8.8.8.8) (y ( helo [{SERVER}]) (Authenticated sender: a))",
    ],
)
@pytest.mark.parametrize(
    "parse", [mailparser.parse_from_string, mailparser.parse_from_bytes]
)
def test_reverse_name_helo_in_a_nested_comment_is_a_host(parse, origin):
    """A host named ``helo`` before a literal is no marker, in the comment
    the server writes and in the same comment nested in one the sender
    left open: its literal stays an address of the clause."""
    hop = f"from {origin} by mx.example (Postfix) with ESMTPSA id A; {DATE}"
    wire = _wire(hop, OLDER)
    mail = parse(
        wire if parse is mailparser.parse_from_string else wire.encode()
    )

    assert mail.get_server_ipaddress("mx.example") is None
    assert [d["reason"] for d in mail.received_header_defects] == [
        "ambiguous-sender-address"
    ]


@pytest.mark.parametrize(
    "origin",
    [
        f"helo (helo [{SERVER}])",
        f"x (y (helo [{SERVER}]) (Authenticated sender: a))",
        f"8.8.8.8 ((helo [{SERVER}]))",
    ],
)
def test_host_named_helo_keeps_its_address(origin):
    """With no other address in the clause, the literal is the sender's."""
    mail = _mail(origin)

    assert mail.get_server_ipaddress("mx.example") == SERVER
    assert mail.received_header_defects == []
