"""Two attachments of one message never share a name on disk.

Win32 drops the trailing dots and spaces of a file name, so
``evidence.pdf.`` and ``evidence.pdf`` are one file there, and on a
share mounted from another system. It also keeps a short alias of a long
name, reads a colon as the start of a stream name and ``NUL`` as a
device; other filesystems have rules of their own. These tests also run
on Windows in CI, the only place where most of the names collide.
"""

import base64
import itertools
import logging
import os

import pytest
from work_budget import CountedNames

import mailparser
from mailparser import utils
from mailparser.utils import (
    _deduplicate_filename,
    _disk_filename,
    _name_on_disk_key,
    _safe_attachment_filename,
    write_attachments,
)


def _message(names):
    """Build a message with one base64 attachment per declared filename.

    Args:
        names (list): declared filenames, written in quoted strings

    Returns:
        bytes: the message; attachment ``i`` holds ``payload-i``
    """
    parts = b"".join(
        b"--ZZ\r\nContent-Type: application/pdf\r\n"
        b'Content-Disposition: attachment; filename="'
        + name.encode("utf-8")
        + b'"\r\nContent-Transfer-Encoding: base64\r\n\r\n'
        + base64.b64encode(f"payload-{i}".encode())
        + b"\r\n"
        for i, name in enumerate(names)
    )
    return (
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=ZZ\r\n\r\n"
        + parts
        + b"--ZZ--\r\n"
    )


def _contents(directory):
    """Return the content of every file of a directory, sorted."""
    return sorted(
        (directory / name).read_bytes() for name in os.listdir(directory)
    )


@pytest.mark.parametrize(
    "names",
    [
        pytest.param(["evidence.pdf.", "evidence.pdf"], id="dot-first"),
        pytest.param(["evidence.pdf", "evidence.pdf."], id="dot-last"),
        pytest.param(["evidence.pdf...", "evidence.pdf"], id="dots"),
        pytest.param(["Evidence.PDF.", "evidence.pdf"], id="dot-and-case"),
        pytest.param(
            ["evidence.pdf", "evidence.pdf.", "evidence.pdf.."], id="three"
        ),
        pytest.param(["evidence.pdf", "evidence.pdf"], id="same-name"),
        pytest.param(["README.", "README"], id="no-extension"),
        pytest.param(["a.pdf", "b.pdf."], id="neighbours"),
    ],
)
def test_each_attachment_is_a_file_of_its_own(tmp_path, names):
    """No attachment replaces another, whatever the declared filenames."""
    mail = mailparser.parse_from_bytes(_message(names))
    assert [a["filename"] for a in mail.attachments] == names

    mail.write_attachments(str(tmp_path))

    assert _contents(tmp_path) == [
        f"payload-{i}".encode() for i in range(len(names))
    ]


def _attachments(names, payload="payload"):
    """Return one binary attachment per name; ``i`` holds ``payload-i``."""
    return [
        {
            "filename": name,
            "payload": base64.b64encode(f"{payload}-{i}".encode()).decode(),
            "binary": True,
        }
        for i, name in enumerate(names)
    ]


@pytest.mark.parametrize(
    "names",
    [
        pytest.param(["evidence.pdf ", "evidence.pdf"], id="space"),
        pytest.param(["evidence.pdf. .", "evidence.pdf"], id="dot-space-dot"),
        pytest.param(["evidence.pdf", "evidence.pdf  "], id="spaces-last"),
        # NTFS: the default stream of a file is the file
        pytest.param(["a.txt", "a.txt::$DATA"], id="default-stream"),
        pytest.param(["a.txt::$data", "a.txt"], id="default-stream-first"),
        # NTFS: a named stream is hidden inside the file before the colon
        pytest.param(["a.txt", "a.txt:s"], id="stream"),
        pytest.param(["a.txt:s", "a.txt"], id="stream-first"),
        pytest.param(["a.txt:s", "a.txt:t"], id="two-streams"),
        pytest.param(["Re: invoice.pdf", "Re"], id="colon-in-subject"),
        # NTFS: the short alias of a long name
        pytest.param(
            ["evidence-long-name.pdf", "EVIDEN~1.PDF"], id="short-alias"
        ),
        pytest.param(
            ["EVIDEN~1.PDF", "evidence-long-name.pdf"], id="short-alias-first"
        ),
        # Win32: a write to the NUL device is lost
        pytest.param(["NUL", "b.txt"], id="device"),
        pytest.param(["nul", "NUL", "Nul"], id="device-thrice"),
        pytest.param(["CON", "AUX", "COM1", "LPT1"], id="old-devices"),
        # Win32 refuses these characters; the files were skipped
        pytest.param(["a<b.txt", "a>b.txt", 'a"b.txt'], id="refused"),
        pytest.param(["a|b?.txt", "a*b\t.txt"], id="refused-more"),
        # Win32: three dots are the directory itself
        pytest.param(["...", "b.txt"], id="dots-only"),
        # APFS reads both normalization forms as one name
        pytest.param(["\u00e9.txt", "e\u0301.txt"], id="normalization"),
        # HFS+ ignores some code points
        pytest.param(["a\u200c.txt", "a.txt"], id="ignorable"),
        pytest.param(["a.txt", "\ufeffa.txt"], id="ignorable-last"),
        pytest.param(["a.txt", "\uff41.txt"], id="full-width"),
    ],
)
def test_names_given_by_the_caller_are_files_of_their_own(tmp_path, names):
    """Whatever the filesystem makes of two names, both payloads are kept
    in a file that the directory lists."""
    write_attachments(_attachments(names), str(tmp_path))

    assert _contents(tmp_path) == [
        f"payload-{i}".encode() for i in range(len(names))
    ]


def test_file_of_an_earlier_batch_is_replaced(tmp_path):
    """Only the files of the batch itself are kept apart."""
    names = ["a.txt", "b.txt", "A.TXT"]
    write_attachments(_attachments(names, "old"), str(tmp_path))
    listed = sorted(os.listdir(tmp_path))

    write_attachments(_attachments(names), str(tmp_path))

    assert sorted(os.listdir(tmp_path)) == listed
    assert _contents(tmp_path) == [b"payload-0", b"payload-1", b"payload-2"]


def test_name_of_a_directory_gives_way_to_the_next(tmp_path):
    """An entry that is no regular file is never written to."""
    (tmp_path / "a.txt").mkdir()

    write_attachments(_attachments(["a.txt", "b.txt"]), str(tmp_path))

    assert sorted(os.listdir(tmp_path)) == ["a.txt", "a_1.txt", "b.txt"]
    assert (tmp_path / "a_1.txt").read_bytes() == b"payload-0"
    assert (tmp_path / "b.txt").read_bytes() == b"payload-1"


def test_file_the_filesystem_stores_under_two_names(tmp_path, monkeypatch):
    """The lookup, not the comparison of names, finds the collision: a
    filesystem that reads ``b.txt`` as ``a.txt`` is simulated here."""
    real_stat = os.stat

    def aliased(path, *args, **kwargs):
        directory, name = os.path.split(str(path))
        alias = {"b.txt": "a.txt", "b_1.txt": "c.txt"}.get(name, name)
        return real_stat(os.path.join(directory, alias), *args, **kwargs)

    monkeypatch.setattr(utils.os, "stat", aliased)

    write_attachments(_attachments(["a.txt", "c.txt", "b.txt"]), str(tmp_path))

    assert sorted(os.listdir(tmp_path)) == ["a.txt", "b_2.txt", "c.txt"]
    assert (tmp_path / "b_2.txt").read_bytes() == b"payload-2"


def test_attachment_without_a_free_name_is_skipped(
    tmp_path, monkeypatch, caplog
):
    """A directory where every name is taken costs one attachment, with a
    warning, never the batch and never an endless search."""
    monkeypatch.setattr(utils, "_SPARE_LOOKUPS", 0)
    # two attachments: four lookups may find a name taken
    for name in ("a.txt", "a_1.txt", "a_2.txt", "a_3.txt", "a_4.txt"):
        (tmp_path / name).mkdir()

    with caplog.at_level(logging.WARNING, logger="mailparser"):
        write_attachments(_attachments(["a.txt", "b.txt"]), str(tmp_path))

    assert (tmp_path / "b.txt").read_bytes() == b"payload-1"
    assert not (tmp_path / "a_5.txt").exists()
    assert "Skipped attachment 'a.txt'" in caplog.text


@pytest.mark.parametrize(
    ("declared", "expected"),
    [
        ("a.txt:s", "a.txt_s"),
        ("a.txt::$DATA", "a.txt__$DATA"),
        ("Re: invoice.pdf", "Re_ invoice.pdf"),
        ('a<b>c"d|e?f*g.txt', "a_b_c_d_e_f_g.txt"),
        ("a\tb\x1fc.txt", "a_b_c.txt"),
        (":", "_"),
        ("plain.txt", "plain.txt"),
    ],
)
def test_win32_characters_are_replaced_on_win32_only(
    monkeypatch, declared, expected
):
    """A colon starts a stream name for Win32 alone: elsewhere the name is
    stored as declared."""
    monkeypatch.setattr(utils, "_WIN32", True)
    assert _disk_filename(declared) == expected
    # the safe_filename of the parsed mail does not depend on the system
    assert _safe_attachment_filename(declared) == declared

    monkeypatch.setattr(utils, "_WIN32", False)
    assert _disk_filename(declared) == declared


def test_lookups_scale_linearly(tmp_path, monkeypatch):
    """One lookup per name handed out, also when every name collides."""
    lookups = 0
    real_stat = os.stat

    def counted(path, *args, **kwargs):
        nonlocal lookups
        lookups += 1
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(utils.os, "stat", counted)
    count = 300

    write_attachments(_attachments(["a.bin", "A.BIN."] * count), str(tmp_path))

    assert len(os.listdir(tmp_path)) == 2 * count
    # a fixed number per attachment: the lookup before the write, the
    # one after it and those of write_sample() itself
    assert lookups <= 8 * (2 * count)


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        (
            ["evidence.pdf.", "evidence.pdf"],
            ["evidence.pdf.", "evidence_1.pdf"],
        ),
        (
            ["evidence.pdf", "evidence.pdf."],
            ["evidence.pdf", "evidence.pdf_1."],
        ),
        (
            ["evidence.pdf ", "evidence.pdf"],
            ["evidence.pdf ", "evidence_1.pdf"],
        ),
        (["a.pdf", "b.pdf."], ["a.pdf", "b.pdf."]),
        (
            ["x.", "x", "x_1", "x. "],
            ["x.", "x_1", "x_1_1", "x_2. "],
        ),
    ],
)
def test_names_on_disk_differ_beyond_trailing_dots_and_spaces(names, expected):
    """The names handed out are distinct for Win32 as they are for POSIX."""
    used = {}

    handed_out = [
        _deduplicate_filename(_safe_attachment_filename(name), used)
        for name in names
    ]

    assert handed_out == expected
    folded = [name.casefold().rstrip(" .") for name in handed_out]
    assert len(set(folded)) == len(names)


def test_trailing_dot_names_scale_linearly():
    """Names that differ by trailing dots share one resume counter."""
    used = CountedNames(8000)

    handed_out = [
        _deduplicate_filename(name, used)
        for _ in range(2000)
        for name in ("a.bin", "a.bin.", "a.bin ", "A.BIN.")
    ]

    assert len({name.casefold().rstrip(" .") for name in handed_out}) == 8000


def _spellings(count):
    """Return ``count`` names that differ in the normalization form of
    their letters only: APFS reads them all as one name."""
    forms = ("\u00e9", "e\u0301")
    return [
        "".join(letters) + ".txt"
        for letters in itertools.islice(
            itertools.product(forms, repeat=11), count
        )
    ]


def test_normalization_forms_share_one_key():
    """Whatever the filesystem, the comparison sees one name."""
    assert len({_name_on_disk_key(name) for name in _spellings(2048)}) == 1
    assert _name_on_disk_key("\u00c9.TXT") == _name_on_disk_key("e\u0301.txt")


@pytest.mark.parametrize(
    "ignored",
    ["\u200c", "\u200d", "\u200e", "\u200f", "\u202a", "\u202e", "\ufeff"],
)
def test_format_characters_are_left_out_of_the_key(ignored):
    """HFS+ ignores them anywhere in a name."""
    for name in (f"a{ignored}.txt", f"{ignored}a.txt", f"a.tx{ignored}t"):
        assert _name_on_disk_key(name) == _name_on_disk_key("a.txt")


def test_spellings_of_one_name_cost_a_fixed_number_of_lookups(
    tmp_path, monkeypatch
):
    """Each spelling started its own row of candidates and walked the
    names the others took: 500 000 lookups for 1000 attachments."""
    lookups = 0
    real_stat = os.stat

    def counted(path, *args, **kwargs):
        nonlocal lookups
        lookups += 1
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(utils.os, "stat", counted)
    names = _spellings(600)

    write_attachments(_attachments(names), str(tmp_path))

    assert _contents(tmp_path) == sorted(
        f"payload-{i}".encode() for i in range(len(names))
    )
    assert lookups <= 8 * len(names)


def test_declared_candidates_in_another_form_do_not_hide_an_attachment(
    tmp_path,
):
    """The sender names ``é_1.txt`` ... itself, composed, and then
    ``é.txt`` decomposed: no name is tried on disk a thousand times and
    no attachment is skipped."""
    names = (
        ["\u00e9.txt"]
        + [f"\u00e9_{i}.txt" for i in range(1, 60)]
        + ["e\u0301.txt"]
    )

    write_attachments(_attachments(names), str(tmp_path))

    assert _contents(tmp_path) == sorted(
        f"payload-{i}".encode() for i in range(len(names))
    )


def test_lookups_of_a_batch_have_an_allowance(tmp_path, monkeypatch, caplog):
    """A rule of the filesystem that the key does not hold costs the
    attachments it hits, never a quadratic search: the lookup is made to
    answer that every name is a file of the batch."""
    monkeypatch.setattr(utils, "_SPARE_LOOKUPS", 10)
    lookups = 0
    real_stat = os.stat
    first = None

    def one_file(path, *args, **kwargs):
        nonlocal lookups, first
        lookups += 1
        if os.path.basename(str(path)).startswith("x"):
            first = first or real_stat(path, *args, **kwargs)
            return first
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(utils.os, "stat", one_file)
    names = ["x.txt"] * 50 + ["b.txt"]

    with caplog.at_level(logging.WARNING, logger="mailparser"):
        write_attachments(_attachments(names), str(tmp_path))

    assert (tmp_path / "b.txt").read_bytes() == b"payload-50"
    assert (tmp_path / "x.txt").read_bytes() == b"payload-0"
    assert caplog.text.count("Skipped attachment 'x.txt'") == 49
    assert lookups <= 8 * len(names) + 10


@pytest.mark.parametrize(
    "names",
    [
        ["._a.txt", "a.txt"],
        ["a.txt", "._a.txt"],
        ["._a.txt", "_._a.txt", "a.txt"],
        ["._", "._._a.txt"],
    ],
)
def test_no_name_on_disk_starts_like_an_appledouble_file(tmp_path, names):
    """macOS keeps the attributes of ``a.txt`` in ``._a.txt`` on a volume
    without extended attributes, and replaces an attachment of that
    name."""
    write_attachments(_attachments(names), str(tmp_path))

    assert not [n for n in os.listdir(tmp_path) if n.startswith("._")]
    assert _contents(tmp_path) == [
        f"payload-{i}".encode() for i in range(len(names))
    ]


def test_appledouble_prefix_keeps_the_name_within_the_limit():
    """The underscore put in front counts in the length of the name."""
    name = _disk_filename("._" + "a" * 300 + ".txt")

    assert name.startswith("_._a") and name.endswith(".txt")
    assert len(name.encode()) <= 240
    assert _disk_filename(name) == name


def test_safe_filename_of_the_mail_keeps_the_declared_characters(
    monkeypatch,
):
    """The parsed mail is the same on every system: only the name on disk
    follows the rules of the system that writes."""
    monkeypatch.setattr(utils, "_WIN32", True)
    mail = mailparser.parse_from_bytes(_message(["Re: a.txt", "._b.txt"]))

    assert [a["safe_filename"] for a in mail.attachments] == [
        "Re: a.txt",
        "._b.txt",
    ]


def test_candidates_of_a_dot_name_are_names_on_disk(tmp_path, caplog):
    """``..tar.gz`` split into a root of one dot gave the candidate
    ``._1.tar.gz``: the file was written as ``_._1.tar.gz``, recorded
    under the other name, and replaced by an attachment of that name."""
    names = ["..tar.gz", "..tar.gz", "_._1.tar.gz"]

    with caplog.at_level(logging.WARNING, logger="mailparser"):
        write_attachments(_attachments(names), str(tmp_path))

    assert caplog.text == ""
    assert _contents(tmp_path) == [b"payload-0", b"payload-1", b"payload-2"]


def test_every_candidate_is_the_name_it_is_written_under():
    """The lookup and the write must mean one file."""
    parts = [".", "_", "a", " ", ".tar.gz", ".TAR.XZ", ".txt", "\u200c"]
    for length in range(1, 5):
        for combination in itertools.product(parts, repeat=length):
            try:
                name = _disk_filename("".join(combination))
            except ValueError:
                continue
            used = {}
            for _ in range(3):
                candidate = _deduplicate_filename(name, used)
                assert _disk_filename(candidate) == candidate


def test_candidate_that_is_no_name_on_disk_is_never_written(
    tmp_path, monkeypatch, caplog
):
    """Should a candidate change when it is written, the attachment is
    skipped: written under another name it would not be recorded."""
    real = utils._deduplicate_filename
    monkeypatch.setattr(
        utils,
        "_deduplicate_filename",
        lambda name, used: "._x" if name == "a.txt" else real(name, used),
    )

    with caplog.at_level(logging.WARNING, logger="mailparser"):
        write_attachments(_attachments(["a.txt", "b.txt"]), str(tmp_path))

    assert os.listdir(tmp_path) == ["b.txt"]
    assert "Skipped attachment 'a.txt'" in caplog.text


def test_georgian_alphabets_share_one_key():
    """HFS+ reads the old capitals and the modern letters as one name."""
    for index in range(0x26):
        capital, modern = chr(0x10A0 + index), chr(0x10D0 + index)
        assert _name_on_disk_key(f"{capital}.txt") == _name_on_disk_key(
            f"{modern}.txt"
        )
    assert _name_on_disk_key("\u10a0") != _name_on_disk_key("\u10d1")


def test_attachments_may_be_any_iterable(tmp_path):
    """The batch is counted, not the object the caller passed."""
    write_attachments(iter(_attachments(["a.txt", "b.txt"])), str(tmp_path))

    assert _contents(tmp_path) == [b"payload-0", b"payload-1"]


@pytest.mark.parametrize(
    "media, ext", [("application/pdf", "bin"), ("text/csv", "txt")]
)
def test_declared_names_precede_generated_names(media, ext, tmp_path):
    """Give declared names priority without changing MIME order."""
    name = f"part-1.{ext}"
    declared = name.upper()
    raw = _message([declared, f"part-1_1.{ext}"]).replace(
        b"--ZZ\r\n",
        f"--ZZ\r\nContent-Type: {media}\r\n\r\nnew\r\n--ZZ\r\n".encode(),
        1,
    )
    mail = mailparser.parse_from_bytes(raw)
    assert not mail.has_defects
    before = mail.attachments_json
    assert type(mail.attachments[0]["filename"]) is str
    assert [n["attachment"] for n in mail.mime_tree[1:]] == [0, 1, 2]
    mail.write_attachments(tmp_path)
    assert (tmp_path / declared).read_bytes() == b"payload-0"
    assert (tmp_path / f"part-1_1.{ext}").read_bytes() == b"payload-1"
    assert (tmp_path / f"part-1_2.{ext}").read_bytes() == b"new"
    assert mail.attachments_json == before
    assert mail.attachments[1]["filename"] == declared
