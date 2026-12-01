"""RFC 2047 display words retain their RFC 5322 lexical context."""

import json
from pathlib import Path

import pytest
from work_budget import bounded_address_work, bounded_encoded_word_work

import mailparser
from mailparser.utils import get_addresses


@pytest.mark.parametrize(
    "name, expected",
    [
        ('"=?utf-8?Q?Jos=C3=A9?="', "=?utf-8?Q?Jos=C3=A9?="),
        ("=?utf-8?Q?Jos=C3=A9?=", "José"),
        ('"Alice Example"', "Alice Example"),
        (
            '"=?utf-8?Q?Jos=C3=A9?=" =?utf-8?Q?Andr=C3=A9?=',
            "=?utf-8?Q?Jos=C3=A9?= André",
        ),
        (
            "=?utf-8?Q?Jos=C3=A9?=\r\n\t=?utf-8?Q?_Andr=C3=A9?=",
            "José André",
        ),
        ("=?utf-8?Q?A=2CB=3Cfake=40example.com=3E?=", "A,B<fake@example.com>"),
        ("=?utf-8?Q?=3D=3Futf-8=3FQ=3FAlice=3F=3D?=", "=?utf-8?Q?Alice?="),
        ('"A\\" =?utf-8?Q?Jos=C3=A9?="', 'A" =?utf-8?Q?Jos=C3=A9?='),
        ("José", "José"),
    ],
)
@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_display_words_preserve_quote_context(name, expected, factory):
    """Decode eligible words once without changing mailbox boundaries."""
    value = f"{name} <alice@example.com>, Bob <bob@example.com>"
    raw = f"From: {value}\r\nTo: neighbor@example.com\r\n\r\n"
    mail = (
        mailparser.parse_from_bytes(raw.encode())
        if factory == "bytes"
        else mailparser.parse_from_string(raw)
    )
    assert mail.from_ == [
        (expected, "alice@example.com"),
        ("Bob", "bob@example.com"),
    ]
    assert mail.to == [("", "neighbor@example.com")]
    decoded_json = mail.from_json
    assert isinstance(decoded_json, str)
    assert json.loads(decoded_json) == [list(x) for x in mail.from_]
    if value.isascii() or factory == "string":
        raw_json = mail.from_raw
        assert isinstance(raw_json, str)
        assert json.loads(raw_json) == [value]
    # RFC 2047 section 5 (3): the quoted word stays literal and is
    # reported on the first member only.
    reasons = [d["reason"] for d in mail.address_header_defects]
    in_quotes = name.startswith('"') and "=?" in name
    assert reasons == (["encoded-word-in-quoted-string"] if in_quotes else [])
    assert all(d["occurrence"] == 0 for d in mail.address_header_defects)


@pytest.mark.parametrize(
    "value, expected",
    [
        (
            "Alice (=?utf-8?Q?Andr=C3=A9?=) <alice@example.com>",
            "Alice (André)",
        ),
        ("alice@example.com (=?utf-8?Q?Andr=C3=A9?=)", "André"),
        (
            "Alice (=?utf-8?Q?A=28B=29=5CC?=) <alice@example.com>",
            "Alice (A(B)\\C)",
        ),
    ],
)
def test_comment_words_keep_special_characters_as_data(value, expected):
    """Decoded parentheses and escapes cannot change comment boundaries."""
    mail = mailparser.parse_from_string(f"From: {value}\r\n\r\n")
    assert mail.from_ == [(expected, "alice@example.com")]
    assert not mail.has_defects


def test_get_addresses_retains_undecoded_name_contract():
    """The helper's default still returns literal encoded display words."""
    value = "=?utf-8?Q?Jos=C3=A9?= <alice@example.com>"
    assert get_addresses(value) == [
        ("=?utf-8?Q?Jos=C3=A9?=", "alice@example.com")
    ]


def test_recovery_keeps_raw_name_evidence_and_a_valid_neighbor():
    """Malformed display syntax remains diagnosed after rendering."""
    value = (
        'bad@label "=?utf-8?Q?Jos=C3=A9?=" <alice@example.com>, Bob '
        "<bob@example.com>"
    )
    mail = mailparser.parse_from_string(f"From: {value}\r\n\r\n")
    assert mail.from_ == [
        ("bad@label =?utf-8?Q?Jos=C3=A9?=", "alice@example.com"),
        ("Bob", "bob@example.com"),
    ]
    assert mail.has_defects
    assert mail.address_header_defects[0]["reason"] == (
        "invalid-display-name,encoded-word-in-quoted-string"
    )
    assert mail.address_header_defects[0]["raw"] == value.split(", ")[0]
    assert mail.address_header_defects[0]["recovered"] is True


@pytest.mark.parametrize(
    "value, expected",
    [
        (
            '"José =?utf-8?Q?Alice?=" <alice@example.com>',
            [("José =?utf-8?Q?Alice?=", "alice@example.com")],
        ),
        (
            'Name <"=?utf-8?Q?Alice?="@example.com>',
            [("Name", '"=?utf-8?Q?Alice?="@example.com')],
        ),
        (
            "=?utf-8?Q?A=22B=5CC?= <alice@example.com>",
            [('A"B\\C', "alice@example.com")],
        ),
        (
            "=?utf-8?Q?A=0D=0AB?= <alice@example.com>",
            [("=?utf-8?Q?A=0D=0AB?=", "alice@example.com")],
        ),
        (
            "=?utf-8?Q?Alice?=suffix <alice@example.com>",
            [("=?utf-8?Q?Alice?=suffix", "alice@example.com")],
        ),
    ],
)
def test_rendering_cannot_reinterpret_address_or_escaped_text(value, expected):
    """Unicode adaptation and decoded specials preserve lexical identity."""
    mail = mailparser.parse_from_bytes(f"From: {value}\r\n\r\n".encode())
    assert mail.from_ == expected


def test_encoded_names_do_not_hide_invalid_utf8_evidence():
    """Keep invalid-octet diagnostics and the neighboring valid mailbox."""
    value = (
        b'"=?utf-8?Q?Alice?=" <a\xff@example.com>, =?utf-8?Q?Bob?= '
        b"<bob@example.com>"
    )
    mail = mailparser.parse_from_bytes(b"From: " + value + b"\r\n\r\n")
    assert mail.from_ == [("Bob", "bob@example.com")]
    defect = mail.address_header_defects[0]
    assert defect["reason"] == ("invalid-utf8,encoded-word-in-quoted-string")
    assert "\\udcff" in defect["raw"]
    assert defect["recovered"] is False
    assert defect["header"] == "from"
    assert defect["occurrence"] == 0
    assert defect["candidates"] == []


def test_many_display_words_remain_bounded():
    """A long encoded phrase has linear-sized output and one mailbox."""
    count = 8000
    value = "=?utf-8?Q?A?= " * count + "<alice@example.com>"
    with bounded_address_work(len(value)):
        with bounded_encoded_word_work(count, len(value)):
            mail = mailparser.parse_from_string(f"From: {value}\r\n\r\n")
    assert mail.from_ == [("A" * count, "alice@example.com")]


@pytest.mark.parametrize("context", ["phrase", "comment"])
def test_overlong_encoded_word_is_recovered_and_reported(context):
    """Recover the existing corpus name despite its 76-character word."""
    word = (
        "=?UTF-8?B?0YHQu9GD0LbQsdCwINCk0J3QoSDQlNCw0L3QuNC40Lsg0KHRg9Cy0L7RgNC"
        "+0LI=?="
    )
    expected = "служба ФНС Даниил Суворов"
    assert len(word) == 76
    if context == "phrase":
        value = f"{word} <alice@example.com>"
    else:
        value = f"alice@example.com ({word})"
    mail = mailparser.parse_from_bytes(
        f"From: {value}, Bob <bob@example.com>\r\n\r\n".encode()
    )
    assert mail.from_ == [
        (expected, "alice@example.com"),
        ("Bob", "bob@example.com"),
    ]
    assert mail.has_defects
    assert mail.address_header_defects == [
        {
            "reason": "overlong-encoded-word",
            "raw": value,
            "recovered": True,
            "candidates": [
                {
                    "display_name": expected if context == "phrase" else "",
                    "address": "alice@example.com",
                }
            ],
            "header": "from",
            "occurrence": 0,
        }
    ]


def test_overlong_quoted_encoded_looking_text_remains_literal():
    """RFC 2047's length limit does not apply to quoted literal text."""
    word = "=?utf-8?Q?" + "A" * 100 + "?="
    mail = mailparser.parse_from_string(
        f'From: "{word}" <alice@example.com>\r\n\r\n'
    )
    assert mail.from_ == [(word, "alice@example.com")]
    assert [d["reason"] for d in mail.address_header_defects] == [
        "encoded-word-in-quoted-string"
    ]


@pytest.mark.parametrize("terminated", [True, False])
def test_long_encoded_tokens_and_failed_matches_remain_bounded(terminated):
    """Matching a long invalid token must not repeatedly scan its suffix."""
    count = 4000
    word = "=?utf-8?Q?" + "A" * 100 + ("?=" if terminated else "")
    value = (word + " ") * count + "<alice@example.com>"
    with bounded_address_work(len(value)):
        with bounded_encoded_word_work(count, len(value)):
            mail = mailparser.parse_from_string(f"From: {value}\r\n\r\n")
    assert len(mail.from_) == 1
    assert mail.from_[0][1] == "alice@example.com"
    if terminated:
        assert mail.from_[0][0] == "A" * (100 * count)
        assert (
            mail.address_header_defects[0]["reason"] == "overlong-encoded-word"
        )
    else:
        assert mail.from_[0][0] == " ".join([word] * count)


@pytest.mark.parametrize("charset", ["unicode_escape", "raw_unicode_escape"])
@pytest.mark.parametrize("comment", [False, True])
def test_encoded_word_surrogate_is_evidence_not_output(charset, comment):
    """Codec-produced surrogates cannot crash JSON or hide the mailbox."""
    word = f"=?{charset}?b?XHVkODAw?="
    field = f"a@example.com ({word})" if comment else f"{word} <a@example.com>"
    parsed = mailparser.parse_from_string(f"From: {field}\r\n\r\n")
    assert parsed.mail_json.encode("utf-8")
    assert parsed.from_ == [(word, "a@example.com")]
    assert parsed.address_header_defects[0]["reason"] == "invalid-encoded-word"
    assert parsed.address_header_defects[0]["recovered"] is True
    assert parsed.address_header_defects[0]["raw"] == field


@pytest.mark.parametrize("factory", ["bytes", "string"])
@pytest.mark.parametrize(
    "word",
    [
        # One base64 character: decode_header raises HeaderParseError.
        "=?utf-8?b?A?=",
        # Five base64 characters: no padding makes it a whole number.
        "=?utf-8?b?QUJDR?=",
        # Unsupported charset (RFC 2047 section 6.2): LookupError.
        "=?x-no-such-charset?q?Alice?=",
        # An octet that is not UTF-8: UnicodeDecodeError.
        "=?utf-8?q?=FF?=",
    ],
)
@pytest.mark.parametrize("comment", [False, True])
def test_undecodable_encoded_word_stays_literal(factory, word, comment):
    """An encoded word that cannot be decoded is kept as the text it is.

    GHSA-8wfc-rvjf-7xc3: ``decode_header`` raises ``HeaderParseError`` on
    malformed base64, which escaped the address decoder. RFC 2047 section
    6.2 requires the word to be displayed as ordinary text; the mailbox,
    its neighbours and the rest of the message are unaffected.
    """
    field = f"a@example.com ({word})" if comment else f"{word} <a@example.com>"
    raw = (
        f"From: {field}, Bob <bob@example.com>\r\n"
        "To: neighbor@example.com\r\n\r\nbody\r\n"
    )
    if factory == "bytes":
        mail = mailparser.parse_from_bytes(raw.encode("utf-8"))
    else:
        mail = mailparser.parse_from_string(raw)
    assert mail.from_ == [(word, "a@example.com"), ("Bob", "bob@example.com")]
    assert mail.to == [("", "neighbor@example.com")]
    assert mail.has_defects
    assert mail.address_header_defects == [
        {
            "reason": "invalid-encoded-word",
            "raw": field,
            "recovered": True,
            "candidates": [
                {
                    "display_name": "" if comment else word,
                    "address": "a@example.com",
                }
            ],
            "header": "from",
            "occurrence": 0,
        }
    ]
    mail.mail_json.encode("utf-8")


def test_undecodable_encoded_word_next_to_a_decodable_one():
    mail = mailparser.parse_from_string(
        "From: =?utf-8?q?Alice?= =?utf-8?b?A?= <a@example.com>\r\n\r\n"
    )
    assert mail.from_ == [("Alice =?utf-8?b?A?=", "a@example.com")]
    assert mail.address_header_defects[0]["reason"] == "invalid-encoded-word"
    assert mail.address_header_defects[0]["recovered"] is True


def _parse(raw, factory):
    """Parse ``raw`` text through one of the two in-memory factories."""
    if factory == "bytes":
        return mailparser.parse_from_bytes(raw.encode())
    return mailparser.parse_from_string(raw)


def _defect(header, raw, name):
    """Return the expected recovered ``invalid-encoded-word`` entry."""
    return {
        "reason": "invalid-encoded-word",
        "raw": raw,
        "recovered": True,
        "candidates": [{"display_name": name, "address": "a@example.com"}],
        "header": header,
        "occurrence": 0,
    }


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize("comment", [False, True])
@pytest.mark.parametrize(
    "word",
    [
        "=?utf-8?b?!!!!?=",
        "=?utf-8?B?##?=",
        "=?utf-8?b?QU!JD?=",
        "=?utf-8?b?QU=JD?=",
        "=?utf-8?b?A?=",
        "=?utf-8?b?QUJDD?=",
    ],
)
def test_base64_word_outside_alphabet_stays_literal(word, comment, factory):
    """RFC 2045 6.8 / RFC 2047 6.2: text is shown, never decoded away."""
    field = f"a@example.com ({word})" if comment else f"{word} <a@example.com>"
    mail = _parse(f"From: {field}\r\nTo: b@example.com\r\n\r\n", factory)
    assert mail.from_ == [(word, "a@example.com")]
    assert mail.to == [("", "b@example.com")]
    assert mail.has_defects is True
    # A comment is no candidate display name: the raw item keeps it.
    name = "" if comment else word
    assert mail.address_header_defects == [_defect("from", field, name)]
    assert mail.mail_json.encode("utf-8")


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_base64_violation_keeps_neighbouring_members(factory):
    """A bad word leaves valid words of the same list intact."""
    value = (
        "=?utf-8?b?!!!!?= <a@example.com>, =?utf-8?b?QUJD?= <b@example.com>"
    )
    mail = _parse(f"From: {value}\r\n\r\n", factory)
    assert mail.from_ == [
        ("=?utf-8?b?!!!!?=", "a@example.com"),
        ("ABC", "b@example.com"),
    ]
    assert [d["raw"] for d in mail.address_header_defects] == [
        "=?utf-8?b?!!!!?= <a@example.com>"
    ]


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize(
    "word, expected",
    [
        ("=?utf-8?b?QUJD?=", "ABC"),
        ("=?utf-8?b?QUI=?=", "AB"),
        ("=?utf-8?b?QUJ?=", "AB"),
        ("=?utf-8?B?w6k=?=", "\u00e9"),
        ("=?utf-8?q?=ZZ?=", "=ZZ"),
    ],
)
def test_valid_words_have_no_defect(word, expected, factory):
    """Unpadded base64 words and Q words decode as before."""
    mail = _parse(f"From: {word} <a@example.com>\r\n\r\n", factory)
    assert mail.from_ == [(expected, "a@example.com")]
    assert mail.has_defects is False
    assert mail.address_header_defects == []


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_folded_base64_payload_is_no_encoded_word(factory):
    """Whitespace inside a payload ends the token: the text stays as is.

    The standard library reads the spaced word as ``ABC``, so the
    difference is reported (RFC 2047 sections 2 and 6.2).
    """
    mail = _parse("From: =?utf-8?b?QU JD?= <a@example.com>\r\n\r\n", factory)
    assert mail.from_ == [("=?utf-8?b?QU JD?=", "a@example.com")]
    assert [d["reason"] for d in mail.address_header_defects] == [
        "invalid-encoded-word"
    ]


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_malformed_fixture_keeps_base64_words(factory):
    """The fixture shows From and Subject as text, with their defects."""
    path = Path(__file__).parent / "mails" / "mail_malformed_10"
    word = "=?utf-8?b?!!!!?="
    if factory == "bytes":
        mail = mailparser.parse_from_bytes(path.read_bytes())
    else:
        mail = mailparser.parse_from_string(path.read_bytes().decode())
    assert mail.from_ == [(word, "sender@example.com")]
    assert mail.subject == word
    # "##??=" holds a question mark: RFC 2047 section 2 gives no word.
    assert mail.to == [("=?utf-8?b?##??=", "victim@example.com")]
    assert mail.has_defects is True
    assert mail.address_header_defects == [
        {
            "reason": "invalid-encoded-word",
            "raw": f"{word} <sender@example.com>",
            "recovered": True,
            "candidates": [
                {"display_name": word, "address": "sender@example.com"}
            ],
            "header": "from",
            "occurrence": 0,
        }
    ]
    assert mail.header_decoding_defects == [
        {
            "reason": "invalid-encoded-word",
            "raw": word,
            "header": "subject",
            "occurrence": 0,
            "part": 0,
            "recovered": True,
        }
    ]


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize(
    "word", ["=?utf-8?b??=", "=?utf-8?b?=?=", "=?utf-8?b?==?=", "=?utf-8?q??="]
)
def test_empty_encoded_text_is_no_encoded_word(word, factory):
    """RFC 2047 section 2: encoded-text is one or more characters.

    An empty payload, or a ``B`` payload of padding only, decoded to
    nothing, so ``Pay=?utf-8?b?==?=Pal`` read as ``PayPal`` with no
    defect. The word stays literal and is reported.
    """
    raw = f"From: {word} <a@example.com>\r\nSubject: x\r\n\r\n"
    mail = _parse(raw, factory)
    assert mail.from_ == [(word, "a@example.com")]
    assert mail.has_defects
    assert mail.address_header_defects[0]["reason"] == "invalid-encoded-word"
    assert mail.address_header_defects[0]["recovered"] is True


def _quoted(name, address="x@evil.example"):
    """Return the expected entry for a quoted display ``name``."""
    return {
        "reason": "encoded-word-in-quoted-string",
        "raw": f'"{name}" <{address}>',
        "recovered": True,
        "candidates": [{"display_name": name, "address": address}],
        "header": "from",
        "occurrence": 0,
    }


@pytest.mark.parametrize("factory", ["string", "bytes"])
@pytest.mark.parametrize(
    "name",
    [
        "=?utf-8?q?PayPal_Billing?=",
        "a =?utf-8?b?UGF5UGFs?= b",
        "=?utf-8?b?QU JD?=",
    ],
)
def test_quoted_encoded_word_stays_literal_and_is_reported(name, factory):
    """RFC 2047 sections 5 (3) and 6.2; the neighbours are untouched."""
    raw = (
        f'From: "{name}" <x@evil.example>, Good Name <c@d.example>\r\n'
        f'To: "{name}" <y@example.com>\r\n\r\n'
    )
    mail = (
        mailparser.parse_from_bytes(raw.encode())
        if factory == "bytes"
        else mailparser.parse_from_string(raw)
    )
    assert mail.from_ == [
        (name, "x@evil.example"),
        ("Good Name", "c@d.example"),
    ]
    assert mail.has_defects is True
    assert [
        (d["header"], d["occurrence"], d["reason"], d["raw"])
        for d in mail.address_header_defects
    ] == [
        (
            "from",
            0,
            "encoded-word-in-quoted-string",
            f'"{name}" <x@evil.example>',
        ),
        (
            "to",
            0,
            "encoded-word-in-quoted-string",
            f'"{name}" <y@example.com>',
        ),
    ]
    assert mail.address_header_defects[0] == _quoted(name)


def test_quoted_encoded_word_in_second_member_and_second_header():
    """Occurrence context is kept and the first member stays intact."""
    mail = mailparser.parse_from_string(
        "From: Good <a@b.example>\r\n"
        'From: Fine <c@d.example>, "=?utf-8?q?x?=" <e@f.example>\r\n\r\n'
    )
    assert [d["occurrence"] for d in mail.address_header_defects] == [1]
    assert mail.address_header_defects[0]["candidates"] == [
        {"display_name": "=?utf-8?q?x?=", "address": "e@f.example"}
    ]


@pytest.mark.parametrize(
    "value",
    [
        '"plain =?utf-8 text" <a@example.com>',
        '"=?utf-8?q?unterminated" <a@example.com>',
        "(=?utf-8?q?x?=) <a@example.com>",
        'Name <"=?utf-8?q?x?="@example.com>',
        "=?utf-8?q?x?= <a@example.com>",
    ],
)
def test_other_contexts_are_not_the_quoted_defect(value):
    """Comments, phrases, local parts and partial words are not reported."""
    mail = mailparser.parse_from_string(f"From: {value}\r\n\r\n")
    assert "encoded-word-in-quoted-string" not in json.dumps(
        mail.address_header_defects
    )


def test_quoted_equals_signs_are_matched_once_each(monkeypatch):
    """One anchored match per ``=``, however many the string holds."""
    from mailparser import addresses

    count = 100_000
    attempts = []
    pattern = addresses._SPACED_WORD

    class CountedPattern:
        def match(self, *args):
            attempts.append(1)
            return pattern.match(*args)

    monkeypatch.setattr(addresses, "_SPACED_WORD", CountedPattern())
    value = '"' + "=" * count + '" <alice@example.com>'
    with bounded_address_work(len(value)):
        mail = mailparser.parse_from_string(f"From: {value}\r\n\r\n")
    assert mail.from_ == [("=" * count, "alice@example.com")]
    assert not mail.address_header_defects
    assert 0 < len(attempts) <= 2 * count


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_word_match_running_past_the_quote_keeps_the_quote_state(factory):
    """A spaced word never decodes a word of the next quoted string.

    ``"=?utf-8?q?a" ?= " =?utf-8?q?PayPal?= " <x@evil.example>`` holds
    one quoted string that closes at the second quote, a stray ``?=``
    and a second quoted string; a match consumed past the first closing
    quote flipped the state and decoded the word of the second one as
    phrase (RFC 5322 section 3.2.4, RFC 2047 sections 5 (3) and 6.2).
    """
    raw = (
        'From: "=?utf-8?q?a" ?= " =?utf-8?q?PayPal?= " <x@evil.example>'
        "\r\n\r\n"
    )
    mail = (
        mailparser.parse_from_bytes(raw.encode())
        if factory == "bytes"
        else mailparser.parse_from_string(raw)
    )

    assert [address for _, address in mail.from_] == ["x@evil.example"]
    # The word stays as sent; it is not decoded into ``PayPal``.
    assert "=?utf-8?q?PayPal?=" in mail.from_[0][0]
    assert "PayPal" not in mail.from_[0][0].replace("=?utf-8?q?PayPal?=", "")
    assert mail.has_defects is True
    assert any(
        "encoded-word-in-quoted-string" in d["reason"]
        for d in mail.address_header_defects
    )


@pytest.mark.parametrize("factory", ["string", "bytes"])
def test_backslash_in_a_quoted_word_is_still_reported(factory):
    """A backslash inside the word does not hide the defect.

    ``"=?utf-8?q?Pay\\Pal?="`` is a quoted word that
    ``email.policy.default`` decodes as ``Pay\\Pal``: the differential
    ``encoded-word-in-quoted-string`` exists for (RFC 2047 sections 5
    (3) and 6.2).  The match ends in ``?=``, so the backslash cannot
    change the state of the quotes.
    """
    raw = 'From: "=?utf-8?q?Pay\\Pal?=" <x@a.example>, y@b.example\r\n\r\n'
    mail = (
        mailparser.parse_from_bytes(raw.encode())
        if factory == "bytes"
        else mailparser.parse_from_string(raw)
    )

    # The quoted-pair removes the backslash (RFC 5322 section 3.2.1).
    assert mail.from_ == [
        ("=?utf-8?q?PayPal?=", "x@a.example"),
        ("", "y@b.example"),
    ]
    assert [d["reason"] for d in mail.address_header_defects] == [
        "encoded-word-in-quoted-string"
    ]
    assert mail.address_header_defects[0]["occurrence"] == 0
