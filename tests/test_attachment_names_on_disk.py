"""Two attachments of one message never share a name on disk.

Win32 drops the trailing dots and spaces of a file name, so
``evidence.pdf.`` and ``evidence.pdf`` are one file there, and on a
share mounted from another system. These tests also run on Windows in
CI, the only place where the names collide.
"""

import base64
import os

import pytest
from work_budget import CountedNames

import mailparser
from mailparser.utils import (
    _deduplicate_filename,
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


@pytest.mark.parametrize(
    "names",
    [
        pytest.param(["evidence.pdf ", "evidence.pdf"], id="space"),
        pytest.param(["evidence.pdf. .", "evidence.pdf"], id="dot-space-dot"),
        pytest.param(["evidence.pdf", "evidence.pdf  "], id="spaces-last"),
    ],
)
def test_names_given_by_the_caller_are_files_of_their_own(tmp_path, names):
    """A trailing space reaches the disk only through the caller."""
    attachments = [
        {
            "filename": name,
            "payload": base64.b64encode(f"payload-{i}".encode()).decode(),
            "binary": True,
        }
        for i, name in enumerate(names)
    ]

    write_attachments(attachments, str(tmp_path))

    assert _contents(tmp_path) == [
        f"payload-{i}".encode() for i in range(len(names))
    ]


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
