"""Public contract for a single receiving server's SMTP peer evidence."""

import email.policy
import ipaddress
import json
import logging
from copy import deepcopy

import pytest
from parse_routes import PARSE_ROUTES, parse_route

import mailparser

_MX = "mx.example.com"
_DATE = "Tue, 1 Jul 2025 10:00:00 +0000"
_BODY = f"Date: {_DATE}\r\nFrom: a@example.com\r\n\r\nHello"
_PEER = "8.8.8.8"
_OTHER = "1.1.1.1"
_HOP = f"from relay.example ([{_PEER}]) by {_MX}"
_CONFLICT = f"from relay.example ([{_PEER}] [{_OTHER}]) by {_MX}"


def _mail(hop):
    return mailparser.parse_from_string(f"Received: {hop}; {_DATE}\r\n{_BODY}")


@pytest.mark.parametrize("parsed", [False, True])
def test_no_trace(parsed):
    """An observation alone cannot supply a missing trace field."""
    mail = (
        mailparser.parse_from_string(_BODY)
        if parsed
        else mailparser.MailParser()
    )
    assert mail.get_sender_ip_evidence(_MX, observed_peer_ip=_PEER) == {
        "ip": None,
        "status": "missing",
        "observed_peer_ip": _PEER,
        "evidence": None,
        "candidates": [],
        "reasons": ["no-received"],
    }


@pytest.mark.parametrize(
    "hop,receiver,candidates,observed,status,selected,reasons",
    [
        (
            "unknown",
            None,
            [],
            _PEER,
            "not-comparable",
            None,
            ["unresolved-receiver"],
        ),
        (
            _CONFLICT,
            _MX,
            [_PEER, _OTHER],
            _PEER,
            "ambiguous",
            None,
            ["ambiguous-peer"],
        ),
        (
            f"from relay.example ([01.2.3.4]) by {_MX}",
            _MX,
            [],
            None,
            "ambiguous",
            None,
            ["invalid-peer"],
        ),
        (
            f"from relay.example by {_MX}",
            _MX,
            [],
            _PEER,
            "missing",
            None,
            ["no-peer"],
        ),
        (_HOP, _MX, [_PEER], None, "unverified", _PEER, ["no-observation"]),
        (_HOP, _MX, [_PEER], _OTHER, "mismatch", None, ["peer-mismatch"]),
        (_HOP, _MX, [_PEER], _PEER, "consistent", _PEER, []),
        (
            _CONFLICT.replace(_MX, "edge.example"),
            "edge.example",
            [_PEER, _OTHER],
            _PEER,
            "not-comparable",
            None,
            ["different-receiver"],
        ),
        (
            _HOP.replace(_PEER, "10.0.0.5"),
            _MX,
            ["10.0.0.5"],
            _OTHER,
            "mismatch",
            None,
            ["peer-mismatch", "non-public-peer"],
        ),
    ],
)
def test_decision(
    hop, receiver, candidates, observed, status, selected, reasons
):
    """Check all public fields and the precedence of comparison rules."""
    mail = _mail(hop)
    result = mail.get_sender_ip_evidence(
        trusted_server=_MX, observed_peer_ip=observed
    )
    assert result == {
        "ip": selected,
        "observed_peer_ip": observed,
        "status": status,
        "evidence": {
            "header": "received",
            "occurrence": 0,
            "clause": "from" if receiver else None,
            "receiving_server": receiver,
            "raw": f"{hop}; {_DATE}",
        },
        "candidates": candidates,
        "reasons": reasons,
    }
    assert (
        json.loads(json.dumps(result, ensure_ascii=False).encode()) == result
    )


@pytest.mark.parametrize("route", [*PARSE_ROUTES, "caller"])
@pytest.mark.parametrize("fold", ["\r\n\t", "\r\n \r\n\t"])
def test_folded_trace(route, fold, tmp_path):
    """Keep regular and obsolete folds verbatim on every route."""
    first = f"from relay.example ([10.0.0.5]){fold}by {_MX}; {_DATE}"
    text = f"Received: {first}\r\nReceived: {_HOP}; {_DATE}\r\n{_BODY}"
    if route == "caller":
        message = email.message_from_string(text, policy=email.policy.default)
        mail = mailparser.MailParser(message)
    else:
        mail = parse_route(text, route, tmp_path / "trace.eml")
    assert len(mail.received) == 2
    before = deepcopy((mail.received, mail.received_raw, mail.mail_json))
    result = mail.get_sender_ip_evidence(
        "MX.Example.COM.", observed_peer_ip="10.0.0.5"
    )
    assert result["evidence"]["raw"] == first
    assert result["evidence"]["occurrence"] == 0
    assert result["candidates"] == ["10.0.0.5"]
    assert result["status"] == "consistent"
    assert result["ip"] is None
    assert result["reasons"] == ["non-public-peer"]
    assert mail.get_server_ipaddress(_MX) is None
    assert (mail.received, mail.received_raw, mail.mail_json) == before


@pytest.mark.parametrize("hop", [_HOP, _CONFLICT])
def test_comparison_is_local_to_call(hop, caplog):
    """Observations and changes to returned data leave the parser intact."""
    mail = _mail(hop)
    defects = deepcopy(mail.received_header_defects)
    if hop == _CONFLICT:
        assert mail.has_defects
        assert defects[0]["reason"] == "ambiguous-sender-address"
        assert defects[0]["raw"] == f"{hop}; {_DATE}"
        assert defects[0]["occurrence"] == 0
        assert defects[0]["recovered"] is False
    before = mail.mail_json
    has_defects = mail.has_defects
    offline = mail.get_sender_ip_evidence(_MX)
    with caplog.at_level(logging.DEBUG):
        for observed in (_PEER, "10.0.0.77"):
            result = mail.get_sender_ip_evidence(
                _MX, observed_peer_ip=observed
            )
            if hop == _CONFLICT:
                assert result["status"] == "ambiguous"
                assert result["ip"] is None
            assert result["candidates"] == offline["candidates"]
            result["candidates"].clear()
            result["reasons"].clear()
            result["evidence"].clear()
            assert mail.get_sender_ip_evidence(_MX) == offline
            assert mail.mail_json == before
            assert mail.has_defects == has_defects
            assert mail.received_header_defects == defects
    assert "10.0.0.77" not in caplog.text


@pytest.mark.parametrize(
    "literal,observed,public",
    [
        (
            "IPv6:2001:4860:4860::8888",
            "2001:4860:4860:0:0:0:0:8888",
            True,
        ),
        ("IPv6:::ffff:808:808", "::ffff:8.8.8.8", True),
        ("IPv6:::ffff:a00:5", "::ffff:10.0.0.5", False),
        ("224.0.0.1", "224.0.0.1", False),
        ("100.64.0.1", "100.64.0.1", False),
    ],
)
def test_public_selection(literal, observed, public):
    """Compare equivalent spellings separately from public eligibility."""
    # ipaddress renders mapped peers in dotted form on newer Python.
    canonical = str(ipaddress.ip_address(observed))
    mail = _mail(_HOP.replace(_PEER, literal))
    result = mail.get_sender_ip_evidence(_MX, observed_peer_ip=observed)
    assert result["status"] == "consistent"
    assert result["observed_peer_ip"] == canonical
    assert result["candidates"] == [canonical]
    assert result["ip"] == (canonical if public else None)
    assert result["reasons"] == ([] if public else ["non-public-peer"])


def test_same_address_family_required():
    """Mapped IPv6 and plain IPv4 remain distinct observations."""
    mail = _mail(_HOP.replace(_PEER, f"{_PEER}] [{_PEER}"))
    result = mail.get_sender_ip_evidence(
        _MX, observed_peer_ip="::ffff:8.8.8.8"
    )
    assert result["candidates"] == [_PEER]
    assert result["status"] == "mismatch"
    assert result["ip"] is None


@pytest.mark.parametrize(
    "host",
    [
        "",
        " ",
        ".example",
        "mx..example",
        "*.example",
        "m_x.example",
        "-mx.example",
        "café.example",
        "a" * 64 + ".example",
    ],
)
def test_invalid_receiver(host):
    """Require a full ASCII hostname before consulting message data."""
    with pytest.raises(ValueError):
        mailparser.MailParser().get_sender_ip_evidence(host)


@pytest.mark.parametrize(
    "peer",
    ["", "mx.example", "[::1]", "fe80::1%eth0", "8.8.8.8:25", "8.8.8.8/32"],
)
def test_invalid_observation(peer):
    """Only bare peer addresses are valid."""
    with pytest.raises(ValueError):
        mailparser.MailParser().get_sender_ip_evidence(
            _MX, observed_peer_ip=peer
        )


def test_argument_types():
    """Reject non-string input and positional observations."""
    read = mailparser.MailParser().get_sender_ip_evidence
    with pytest.raises(TypeError):
        read(None)
    with pytest.raises(TypeError):
        read(_MX, observed_peer_ip=1)
    with pytest.raises(TypeError):
        read(_MX, _PEER)  # pyright: ignore[reportCallIssue]


def test_stored_receiver_spelling():
    """Compare ASCII A-labels while preserving the original field."""
    hop = _HOP.replace(_MX, "MX.XN--CAF-DMA.EXAMPLE.")
    result = _mail(hop).get_sender_ip_evidence("mx.xn--caf-dma.example")
    assert result["status"] == "unverified"
    assert result["ip"] == _PEER
    assert result["evidence"]["raw"] == f"{hop}; {_DATE}"


def test_non_octet_surrogate():
    """Retain an unreadable code point in the serializable raw view."""
    hop = f"{_HOP} (relay \ud800)"
    result = _mail(hop).get_sender_ip_evidence(_MX)
    assert result["evidence"]["raw"] == f"{_HOP} (relay \\ud800); {_DATE}"
    encoded = json.dumps(result, ensure_ascii=False).encode("utf-8")
    assert json.loads(encoded) == result


def test_site_local_peer():
    """Deprecated IPv6 site-local space cannot identify a public peer."""
    mail = _mail(_HOP.replace(_PEER, "IPv6:fec0::1"))
    result = mail.get_sender_ip_evidence(_MX, observed_peer_ip="fec0::1")
    assert result["status"] == "consistent"
    assert result["candidates"] == ["fec0::1"]
    assert result["reasons"] == ["non-public-peer"]
    assert mail.get_server_ipaddress(_MX) is None


def test_runtime_classification():
    """Older ipaddress releases classify 192.0.0.8 as global."""
    peer = "192.0.0.8"
    mail = _mail(_HOP.replace(_PEER, peer))
    expected = peer if ipaddress.ip_address(peer).is_global else None
    assert mail.get_server_ipaddress(_MX) == expected


@pytest.mark.parametrize("second", ["IPv6:::ffff:808:808", _PEER])
def test_mapped_diagnostics(second):
    """Trace diagnostics and evidence must agree on address families."""
    first = f"IPv6:::ffff:{_PEER}"
    hop = _HOP.replace(_PEER, f"{first}] [{second}")
    mail = _mail(hop)
    result = mail.get_sender_ip_evidence(_MX)
    mapped = str(ipaddress.ip_address(f"::ffff:{_PEER}"))
    if second == _PEER:
        assert result["candidates"] == [mapped, _PEER]
        assert result["status"] == "ambiguous"
        assert mail.has_defects
        (defect,) = mail.received_header_defects
        assert defect["reason"] == "ambiguous-sender-address"
        assert defect["raw"] == result["evidence"]["raw"]
        assert defect["occurrence"] == 0
    else:
        assert result["candidates"] == [mapped]
        assert result["ip"] == mapped
        assert mail.received_header_defects == []


def test_invalid_decimal_peer():
    """Out-of-range octets are evidence of an invalid peer."""
    mail = _mail(f"from relay.example (999.999.999.999) by {_MX}")
    result = mail.get_sender_ip_evidence(_MX)
    assert result["status"] == "ambiguous"
    assert result["reasons"] == ["invalid-peer"]
    assert result["ip"] is None
    assert result["candidates"] == []
    assert "999.999.999.999" in result["evidence"]["raw"]


def test_comment_only_trace_and_literal_method_name():
    """RFC 5322 erratum 3979 permits a trace with only CFWS tokens."""
    raw = f"(trace); {_DATE}"
    name = "Get_Sender_IP_Evidence"
    mail = mailparser.parse_from_string(
        f"Received: {raw}\r\n{name}: example\r\n\r\n"
    )
    result = mail.get_sender_ip_evidence(_MX)
    assert result["status"] == "not-comparable"
    assert result["reasons"] == ["unresolved-receiver"]
    assert result["evidence"]["raw"] == raw
    assert result["evidence"]["clause"] is None
    assert mail.headers[name] == "example"
    assert mail.get_server_ipaddress(_MX) is None
