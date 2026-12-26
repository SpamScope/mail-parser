#!/usr/bin/env python

"""
Copyright 2017 Fedele Mantuano (https://twitter.com/fedelemantuano)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
"""

import base64
import email.utils
import inspect
import os
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from work_budget import CountedNames, bounded_address_work, bounded_text_work

from mailparser import utils
from mailparser.exceptions import (
    MailParserOSError,
    MailParserPathError,
    MailParserReceivedParsingError,
)
from mailparser.utils import (
    _GETADDRESSES_SUPPORTS_STRICT,
    decode_header_part,
    find_between,
    get_addresses,
    msgconvert,
    parse_received,
    ported_open,
    ported_string,
    receiveds_parsing,
)


class TestUtils(unittest.TestCase):
    def test_ported_string_with_invalid_encoding(self):
        """Test ported_string with invalid encoding falls back to utf-8"""
        # Test with invalid encoding name
        data = b"Test data"
        result = ported_string(data, encoding="invalid-encoding-name")
        self.assertEqual(result, "Test data")

    def test_ported_string_unicode_decode_error(self):
        """Test ported_string handles UnicodeDecodeError"""
        # Create data that will cause UnicodeDecodeError with certain encoding
        data = b"\xff\xfe"  # Invalid UTF-8 sequence
        result = ported_string(data, encoding="ascii")
        # Should fall back to utf-8 with errors='ignore'
        self.assertIsInstance(result, str)

    def test_decode_header_part_with_header_parse_error(self):
        """Test decode_header_part handles HeaderParseError"""
        from email.errors import HeaderParseError

        # Mock decode_header to raise HeaderParseError
        with patch(
            "mailparser.utils.decode_header",
            side_effect=HeaderParseError("Header parsing failed"),
        ):
            result = decode_header_part("problematic_header")
            # Should return the original header on error
            self.assertEqual(result, "problematic_header")

    def test_find_between_with_value_error(self):
        """Test find_between when tokens not found"""
        result = find_between("text without tokens", "START", "END")
        self.assertIsNone(result)

    def test_msgconvert_oserror(self):
        """Test msgconvert raises MailParserOSError when tool not found"""
        with tempfile.NamedTemporaryFile(suffix=".msg", delete=False) as tmp:
            tmp_name = tmp.name

        try:
            # Mock subprocess.Popen to raise OSError
            with patch(
                "subprocess.Popen", side_effect=OSError("Command not found")
            ):
                with self.assertRaises(MailParserOSError) as context:
                    msgconvert(tmp_name)
                self.assertIn("msgconvert", str(context.exception))
        finally:
            if os.path.exists(tmp_name):  # pragma: no cover
                os.unlink(tmp_name)

    def test_msgconvert_nonzero_exit(self):
        """A failed conversion must never return the temporary EML."""
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch("tempfile.tempdir", directory),
                patch("subprocess.Popen") as start,
            ):
                process = start.return_value
                process.returncode = 2
                process.communicate.return_value = (b"private", None)
                with self.assertRaises(MailParserOSError) as exc:
                    msgconvert("input file.msg")
            self.assertEqual(str(exc.exception), "msgconvert exited with 2")
            self.assertEqual(os.listdir(directory), [])
            command = start.call_args.args[0]
            self.assertEqual(command[:2], ["msgconvert", "--outfile"])
            self.assertEqual(command[3:], ["input file.msg"])
            self.assertIs(start.call_args.kwargs["stderr"], subprocess.DEVNULL)
            process.communicate.assert_called_once_with(
                timeout=utils._MSGCONVERT_TIMEOUT
            )

    def test_msgconvert_success(self):
        """Test msgconvert successful execution"""
        with tempfile.NamedTemporaryFile(suffix=".msg", delete=False) as tmp:
            tmp_name = tmp.name

        try:
            # Mock successful subprocess execution
            mock_process = Mock(returncode=0)
            mock_process.communicate.return_value = (
                b"Conversion successful",
                b"",
            )

            with patch("subprocess.Popen", return_value=mock_process):
                temp_file, stdout = msgconvert(tmp_name)
                self.assertIsInstance(temp_file, str)
                self.assertEqual(stdout, "Conversion successful")
                # Clean up the temp file
                if os.path.exists(temp_file):  # pragma: no cover
                    os.unlink(temp_file)
        finally:
            if os.path.exists(tmp_name):  # pragma: no cover
                os.unlink(tmp_name)

    def test_safe_remove_missing_path_ignored(self):
        """_safe_remove swallows OSError when the file is already gone."""
        from mailparser.utils import _safe_remove

        missing = os.path.join(
            tempfile.gettempdir(), "mailparser-nonexistent-xyz"
        )
        if os.path.exists(missing):  # pragma: no cover
            os.unlink(missing)
        # Must not raise even though the path does not exist.
        _safe_remove(missing)

    def test_extract_msg_convert_non_email(self):
        """extract_msg_convert raises MailParserOSError for a non-email
        .msg."""
        from mailparser.utils import extract_msg_convert

        # A MSGFile that is not an email (contact/calendar) has no
        # asEmailMessage attribute; spec=["close"] makes getattr return None.
        fake_msg = Mock(spec=["close"])
        fake_extract_msg = Mock()
        fake_extract_msg.openMsg.return_value = fake_msg

        with patch.dict("sys.modules", {"extract_msg": fake_extract_msg}):
            with self.assertRaises(MailParserOSError) as context:
                # The path is opened before the conversion: any file.
                extract_msg_convert(__file__)
        self.assertIn("not a convertible email", str(context.exception))
        fake_msg.close.assert_called_once()

    def test_msgconvert_timeout(self):
        """msgconvert aborts and cleans up if the helper exceeds the
        timeout."""
        with tempfile.NamedTemporaryFile(suffix=".msg", delete=False) as tmp:
            tmp_name = tmp.name

        mock_process = Mock()
        # First communicate() (with timeout) raises; the second, after kill(),
        # reaps the process and returns normally.
        mock_process.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd="msgconvert", timeout=1),
            (b"", b""),
        ]

        try:
            with patch("subprocess.Popen", return_value=mock_process):
                with self.assertRaises(MailParserOSError) as context:
                    msgconvert(tmp_name)
            self.assertIn("did not finish", str(context.exception))
            mock_process.kill.assert_called_once()
        finally:
            if os.path.exists(tmp_name):  # pragma: no cover
                os.unlink(tmp_name)

    def test_parse_received_space_padding_is_linear(self):
        """Padding must be traversed with linear scanning work."""
        received = (
            "from host "
            + " " * 20000
            + "nope; Mon, 10 Aug 2026 09:00:00 +0000"
        )
        with bounded_text_work(utils, ("split_received",), len(received)):
            result = parse_received(received)
        self.assertIsInstance(result, dict)
        self.assertEqual(result["date"], "Mon, 10 Aug 2026 09:00:00 +0000")

    def test_parse_received_no_matches(self):
        """Test parse_received with header that matches nothing"""
        # Header that doesn't match any patterns
        received = "InvalidReceivedHeader"

        with self.assertRaises(MailParserReceivedParsingError) as context:
            parse_received(received)
        self.assertIn("Unable to match any clauses", str(context.exception))

    def test_parse_received_multiple_matches(self):
        """Test parse_received with header that has multiple matches for
        one pattern"""
        # This is a complex edge case - create header with duplicate clause
        # Note: This is hard to trigger with real data, but tests the error
        # handling
        received = "from server1 from server2 by mail.example.com"

        # The function should handle this, might raise error or process
        # normally
        # depending on the regex patterns
        try:
            result = parse_received(received)
            # If it succeeds, result should be a dict
            self.assertIsInstance(result, dict)
        except MailParserReceivedParsingError:  # pragma: no cover
            # This is also acceptable - it means the parser detected the issue
            pass

    def test_receiveds_parsing_mismatch_length(self):
        """Test receiveds_parsing when parsing fails"""
        # Test with receiveds that will fail to parse
        receiveds = ["InvalidReceivedHeader1", "InvalidReceivedHeader2"]

        # These should all fail to parse and fall back to raw format
        result = receiveds_parsing(receiveds)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), len(receiveds))
        # Should have 'raw' key in the results
        self.assertTrue(all("raw" in r or "from" in r for r in result))

    def test_ported_open_python3(self):
        """Test ported_open in Python 3"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False
        ) as tmp:
            tmp.write("test content")
            tmp_name = tmp.name

        try:
            with ported_open(tmp_name) as f:
                content = f.read()
            self.assertEqual(content, "test content")
        finally:
            os.unlink(tmp_name)


class TestUtilsEdgeCases(unittest.TestCase):
    def test_parse_received_with_junk_pattern(self):
        """Test receiveds_parsing removes junk patterns"""
        # Test that JUNK_PATTERN is properly applied
        receiveds = [
            "Received: from server.example.com\n\tby mail.example.com"
        ]

        result = receiveds_parsing(receiveds)
        self.assertIsInstance(result, list)
        self.assertGreater(len(result), 0)

    def test_decode_header_part_unicode_error(self):
        """Test decode_header_part with UnicodeError"""
        # Mock decode_header to raise UnicodeError
        with patch(
            "mailparser.utils.decode_header", side_effect=UnicodeError()
        ):
            result = decode_header_part("test_header")
            self.assertEqual(result, "test_header")

    def test_ported_string_empty_input(self):
        """Test ported_string with empty input"""
        result = ported_string(None)
        self.assertEqual(result, "")

        result = ported_string("")
        self.assertEqual(result, "")

    def test_ported_string_already_string(self):
        """Test ported_string with str input (no conversion needed)"""
        test_str = "Already a string"
        result = ported_string(test_str)
        self.assertEqual(result, test_str)

    def test_ported_string_successful_decode(self):
        """Test ported_string successful decoding with specified encoding"""
        data = "test".encode("utf-8")
        result = ported_string(data, encoding="utf-8")
        self.assertEqual(result, "test")

    def test_decode_header_part_empty(self):
        """Test decode_header_part with empty header"""
        result = decode_header_part("")
        self.assertEqual(result, "")

        result = decode_header_part(None)
        self.assertEqual(result, "")

    def test_find_between_successful(self):
        """Test find_between with successful extraction"""
        from mailparser.utils import find_between

        text = "prefix<content>suffix"
        result = find_between(text, "<", ">")
        self.assertEqual(result, "content")

    def test_find_between_with_whitespace(self):
        """Test find_between strips whitespace"""
        from mailparser.utils import find_between

        text = "prefix<  content  >suffix"
        result = find_between(text, "<", ">")
        self.assertEqual(result, "content")

    def test_fingerprints_with_string_input(self):
        """Test fingerprints with string input (should encode to bytes)"""
        from mailparser.utils import fingerprints

        result = fingerprints("test data")
        self.assertIsNotNone(result.md5)
        self.assertIsNotNone(result.sha1)
        self.assertIsNotNone(result.sha256)
        self.assertIsNotNone(result.sha512)

    def test_fingerprints_with_bytes_input(self):
        """Test fingerprints with bytes input"""
        from mailparser.utils import fingerprints

        result = fingerprints(b"test data")
        self.assertIsNotNone(result.md5)
        self.assertEqual(len(result.md5), 32)
        self.assertEqual(len(result.sha1), 40)
        self.assertEqual(len(result.sha256), 64)
        self.assertEqual(len(result.sha512), 128)

    def test_parse_received_with_multiple_from_clauses(self):
        """parse_received keeps only first 'from' clause (RFC 5321
        one-from rule)"""
        received = (
            "from server.example.com from server2.example.com by "
            "mail.example.com"
        )
        result = parse_received(received)
        self.assertIsInstance(result, dict)
        self.assertEqual(result["from"], "server.example.com")

    def test_get_to_domains_with_keyerror(self):
        """Test get_to_domains handles KeyError gracefully"""
        from mailparser.utils import get_to_domains

        # Test with malformed data that could cause KeyError
        to = [("Name", "email@example.com")]
        reply_to = [("Name2",)]  # Missing email part - could cause KeyError

        result = get_to_domains(to, reply_to)
        # Should handle the error and return only valid domains
        self.assertIn("example.com", result)

    def test_get_to_domains_normal(self):
        """Test get_to_domains with normal input"""
        from mailparser.utils import get_to_domains

        to = [("User1", "user1@example.com"), ("User2", "user2@test.org")]
        reply_to = [("User3", "user3@example.com")]

        result = get_to_domains(to, reply_to)
        self.assertIn("example.com", result)
        self.assertIn("test.org", result)
        # Should deduplicate
        self.assertEqual(result.count("example.com"), 1)

    def test_get_header_no_headers(self):
        """Test get_header when no headers exist"""
        from email.message import Message

        from mailparser.utils import get_header

        msg = Message()
        result = get_header(msg, "X-NonExistent-Header")
        self.assertEqual(result, "")

    def test_get_header_single_header(self):
        """Test get_header with single header value"""
        from email.message import Message

        from mailparser.utils import get_header

        msg = Message()
        msg["X-Test-Header"] = "Test Value"

        result = get_header(msg, "X-Test-Header")
        self.assertEqual(result, "Test Value")

    def test_get_header_multiple_headers(self):
        """Test get_header with multiple header values"""
        from email.message import Message

        from mailparser.utils import get_header

        msg = Message()
        msg["Received"] = "from server1"
        msg["Received"] = "from server2"

        result = get_header(msg, "Received")
        # Should return a list for multiple headers
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 2)

    def test_get_header_matches_header_name_case_insensitively(self):
        """get_header reads every occurrence whatever the name's case"""
        import email

        from mailparser.utils import get_header

        msg = email.message_from_string(
            "Subject: one\r\nSUBJECT: two\r\n\r\nbody"
        )
        self.assertEqual(get_header(msg, "subject"), ["one", "two"])
        self.assertEqual(get_header(msg, "SuBjEcT"), ["one", "two"])
        self.assertEqual(get_header(msg, "x-none"), "")

    def test_get_header_reads_lone_surrogates_of_a_caller_message(self):
        """A message of the caller whose policy refuses a surrogate is read

        ``email.policy.default`` raises when the header is fetched,
        ``compat32`` when the fetched value becomes text.
        """
        import email
        import email.policy

        from mailparser.utils import get_header

        expected = {
            "\ud800 x": "\\ud800 x",
            "Caf\u00e9\udcff": None,
        }
        for policy in (email.policy.default, email.policy.compat32):
            for surrogate, escaped in expected.items():
                with self.subTest(
                    policy=type(policy).__name__, surrogate=ascii(surrogate)
                ):
                    msg = email.message_from_string(
                        f"Subject: {surrogate}\r\n\r\nbody", policy=policy
                    )
                    result = get_header(msg, "subject")
                    assert isinstance(result, str)
                    result.encode("utf-8")
                    if escaped is not None:
                        self.assertEqual(result, escaped)
                    else:
                        self.assertTrue(result.startswith("Caf\u00e9"))

    def test_fetch_header_returns_what_the_policy_fetches(self):
        """fetch_header does not touch a value its policy accepts"""
        import email.policy

        from mailparser.utils import fetch_header

        for policy in (email.policy.default, email.policy.compat32):
            with self.subTest(policy=type(policy).__name__):
                self.assertEqual(
                    str(fetch_header(policy, "Subject", "caf\u00e9")),
                    "caf\u00e9",
                )

    def test_get_mail_keys_complete_true(self):
        """Test get_mail_keys with complete=True"""
        from email.message import Message

        from mailparser.utils import get_mail_keys

        msg = Message()
        msg["Subject"] = "Test"
        msg["From"] = "test@example.com"
        msg["X-Custom-Header"] = "custom"

        result = get_mail_keys(msg, complete=True)
        self.assertIsInstance(result, set)
        self.assertIn("subject", result)
        self.assertIn("from", result)
        self.assertIn("x-custom-header", result)

    def test_get_mail_keys_complete_false(self):
        """Test get_mail_keys with complete=False"""
        from email.message import Message

        from mailparser.utils import get_mail_keys

        msg = Message()
        msg["Subject"] = "Test"
        msg["X-Custom-Header"] = "custom"

        result = get_mail_keys(msg, complete=False)
        self.assertIsInstance(result, set)
        # Should only contain standard headers, not custom ones
        # The custom header should not be included when complete=False

    def test_receiveds_format_successful_parsing(self):
        """Test receiveds_parsing with successfully parsed headers"""
        from mailparser.utils import receiveds_parsing

        # Valid received header that should parse successfully
        receiveds = [
            "from mail.example.com (mail.example.com [192.168.1.1]) "
            "by mx.example.org; Mon, 1 Jan 2024 12:00:00 +0000"
        ]

        result = receiveds_parsing(receiveds)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 1)
        # Should have parsed data, not just raw
        self.assertIn("hop", result[0])

    def test_convert_mail_date(self):
        """Test convert_mail_date function"""
        from mailparser.utils import convert_mail_date

        # Test with a valid date string
        date_str = "Mon, 1 Jan 2024 12:00:00 +0000"
        date_utc, timezone = convert_mail_date(date_str)

        self.assertIsNotNone(date_utc)
        self.assertEqual(timezone, "+0.0")

    def test_convert_mail_date_with_timezone(self):
        """Test convert_mail_date with different timezone"""
        from mailparser.utils import convert_mail_date

        # Test with PST timezone (-0800)
        date_str = "Mon, 1 Jan 2024 12:00:00 -0800"
        date_utc, timezone = convert_mail_date(date_str)

        self.assertIsNotNone(date_utc)
        self.assertEqual(timezone, "-8.0")

    def test_receiveds_not_parsed(self):
        """Test receiveds_not_parsed function directly"""
        from mailparser.utils import receiveds_not_parsed

        receiveds = ["Header1", "Header2", "Header3"]
        result = receiveds_not_parsed(receiveds)

        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 3)
        # Should be in reverse order with hop numbers
        self.assertEqual(result[0]["hop"], 1)
        self.assertEqual(result[1]["hop"], 2)
        self.assertEqual(result[2]["hop"], 3)
        self.assertIn("raw", result[0])

    def test_receiveds_format(self):
        """Test receiveds_format function"""
        from mailparser.utils import receiveds_format

        # Test with basic parsed data
        parsed = [
            {"from": "server1.example.com", "by": "server2.example.com"},
            {"from": "server2.example.com", "by": "server3.example.com"},
        ]

        result = receiveds_format(parsed)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 2)
        # Should add hop numbers
        self.assertEqual(result[0]["hop"], 1)
        self.assertEqual(result[1]["hop"], 2)

    def test_receiveds_format_with_dates(self):
        """Test receiveds_format with date parsing"""
        from mailparser.utils import receiveds_format

        # Test with dates
        parsed = [
            {
                "from": "server1.example.com",
                "by": "server2.example.com",
                "date": "Mon, 1 Jan 2024 12:00:00 +0000",
            },
            {
                "from": "server2.example.com",
                "by": "server3.example.com",
                "date": "Mon, 1 Jan 2024 12:01:00 +0000",
            },
        ]

        result = receiveds_format(parsed)
        self.assertIsInstance(result, list)
        self.assertIn("date_utc", result[0])
        self.assertIn("delay", result[1])

    def test_receiveds_format_with_invalid_date(self):
        """Test receiveds_format handles invalid dates"""
        from mailparser.utils import receiveds_format

        # Test with invalid date that will cause TypeError
        parsed = [
            {
                "from": "server1.example.com",
                "by": "server2.example.com",
                "date": "invalid date format",
            }
        ]

        result = receiveds_format(parsed)
        self.assertIsInstance(result, list)
        # Should handle the error gracefully
        self.assertEqual(result[0]["date_utc"], None)

    def test_write_sample_binary(self):
        """Test write_sample with binary file"""
        import os
        import tempfile

        from mailparser.utils import write_sample

        temp_dir = tempfile.mkdtemp()
        try:
            # Test binary file
            payload = base64.b64encode(b"test binary content").decode()
            write_sample(
                binary=True,
                payload=payload,
                path=temp_dir,
                filename="test_binary.bin",
            )

            file_path = os.path.join(temp_dir, "test_binary.bin")
            self.assertTrue(os.path.exists(file_path))

            with open(file_path, "rb") as f:
                content = f.read()
            self.assertEqual(content, b"test binary content")
        finally:
            # Cleanup
            import shutil

            shutil.rmtree(temp_dir)

    def test_write_sample_text(self):
        """Test write_sample with text file"""
        import os
        import tempfile

        from mailparser.utils import write_sample

        temp_dir = tempfile.mkdtemp()
        try:
            # Test text file
            write_sample(
                binary=False,
                payload="test text content",
                path=temp_dir,
                filename="test_text.txt",
            )

            file_path = os.path.join(temp_dir, "test_text.txt")
            self.assertTrue(os.path.exists(file_path))

            with open(file_path, "r") as f:
                content = f.read()
            self.assertEqual(content, "test text content")
        finally:
            # Cleanup
            import shutil

            shutil.rmtree(temp_dir)

    def test_write_sample_strips_untrusted_path_components(self):
        """Attachment filenames cannot escape the requested output
        directory."""
        from mailparser.utils import write_sample

        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = os.path.join(temp_dir, "attachments")
            write_sample(
                binary=False,
                payload="relative",
                path=output_dir,
                filename="../relative.txt",
            )
            write_sample(
                binary=False,
                payload="absolute",
                path=output_dir,
                filename=os.path.join(temp_dir, "absolute.txt"),
            )
            write_sample(
                binary=False,
                payload="windows",
                path=output_dir,
                filename=r"..\windows.txt",
            )

            self.assertEqual(
                sorted(os.listdir(output_dir)),
                ["absolute.txt", "relative.txt", "windows.txt"],
            )
            self.assertFalse(
                os.path.exists(os.path.join(temp_dir, "relative.txt"))
            )
            self.assertFalse(
                os.path.exists(os.path.join(temp_dir, "absolute.txt"))
            )
            self.assertFalse(
                os.path.exists(os.path.join(temp_dir, "windows.txt"))
            )

    def test_write_sample_rejects_invalid_filenames(self):
        """Empty, dot-only, and NUL-containing filenames are rejected."""
        from mailparser.utils import write_sample

        with tempfile.TemporaryDirectory() as temp_dir:
            for filename in ("", ".", "..", "/", "bad\x00name"):
                with self.subTest(filename=filename):
                    with self.assertRaises(ValueError):
                        write_sample(False, "payload", temp_dir, filename)

    def test_write_sample_rejects_symlink_destination(self):
        """A pre-existing symlink cannot redirect an attachment write."""
        from mailparser.utils import write_sample

        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = os.path.join(temp_dir, "attachments")
            os.makedirs(output_dir)
            target = os.path.join(temp_dir, "outside.txt")
            link = os.path.join(output_dir, "attachment.txt")
            try:
                os.symlink(target, link)
            except (NotImplementedError, OSError):  # pragma: no cover
                self.skipTest("symlinks are not supported")

            # Containment failures keep their own type so that the
            # per-attachment guard in write_attachments() cannot swallow them.
            with self.assertRaises(MailParserPathError):
                write_sample(False, "payload", output_dir, "attachment.txt")
            self.assertFalse(os.path.exists(target))

    def test_deduplicate_attachment_filenames(self):
        """Deduplication preserves extensions and handles existing suffixes."""
        from mailparser.utils import _deduplicate_filename

        used_filenames = {}
        filenames = (
            "report.tar.gz",
            "report.tar.gz",
            "report_1.tar.gz",
            "report.tar.gz",
            ".env",
            ".env",
            "README",
            "README",
        )

        self.assertEqual(
            [
                _deduplicate_filename(filename, used_filenames)
                for filename in filenames
            ],
            [
                "report.tar.gz",
                "report_1.tar.gz",
                "report_1_1.tar.gz",
                "report_2.tar.gz",
                ".env",
                ".env_1",
                "README",
                "README_1",
            ],
        )

    def test_deduplicate_filename_scales_linearly(self):
        """A batch of same-named attachments must not be quadratic."""
        from mailparser.utils import _deduplicate_filename

        used_filenames = CountedNames(16000)
        for _ in range(16000):
            _deduplicate_filename("a.bin", used_filenames)

        self.assertEqual(len(used_filenames), 16000)

    def test_deduplicate_long_names_scale_linearly(self):
        """Names sharing a clamped stem must not rescan the whole range."""
        from mailparser.utils import (
            _deduplicate_filename,
            _safe_attachment_filename,
        )

        used_filenames = CountedNames(8000)
        generated = []
        for i in range(4000):
            # Distinct names that all clamp onto the same stem: keying the
            # resume counter on the name as sent made each one quadratic.
            filename = _safe_attachment_filename(
                "a" * 238 + chr(65 + i % 26) + chr(65 + (i // 26) % 26)
            )
            generated.append(_deduplicate_filename(filename, used_filenames))
            generated.append(_deduplicate_filename(filename, used_filenames))

        self.assertEqual(len(set(generated)), 8000)

    def test_random_string(self):
        """Test random_string function"""
        from mailparser.utils import random_string

        # Test default length
        result = random_string()
        self.assertEqual(len(result), 10)
        self.assertTrue(result.isalpha())
        self.assertTrue(result.islower())

        # Test custom length
        result = random_string(20)
        self.assertEqual(len(result), 20)

    def test_parse_received_single_match_standard_pattern(self):
        """Test parse_received with exactly one match from standard patterns"""
        from mailparser.utils import parse_received

        # Use a real received header that will match standard patterns
        # This should trigger the else block at lines 267-269
        received = (
            "from smtprelay.b.hostedemail.com (64.98.42.207) "
            "by smtp.server.net with SMTP; 22 Aug 2016 14:23:01 -0000"
        )

        result = parse_received(received)

        # Should successfully parse and return dict
        self.assertIsInstance(result, dict)
        # Should have multiple keys extracted
        self.assertIn("from", result)
        self.assertIn("by", result)
        self.assertIn("with", result)
        self.assertIn("date", result)

    def test_receiveds_format_delay_no_previous_date(self):
        """Test receiveds_format delay calculation when first entry has
        no valid date"""
        from mailparser.utils import receiveds_format

        # NOTE: receiveds_format processes the list in REVERSE order ([::-1])
        # So we need the second item to have the invalid date
        # After reversal, invalid date will be first, then valid date second
        parsed = [
            {
                "from": "server1.example.com",
                "by": "server2.example.com",
                # Valid date - will be processed second
                "date": "Mon, 1 Jan 2024 12:01:00 +0000",
            },
            {
                "from": "server2.example.com",
                "by": "server3.example.com",
                # Will fail - will be processed first
                "date": "completely invalid garbage",
            },
        ]

        result = receiveds_format(parsed)

        # After reversal, result[0] (hop 1) should have None date
        self.assertIsNone(result[0].get("date_utc"))
        # result[1] (hop 2) should have delay=0 because before date is None
        # (line 432)
        self.assertEqual(result[1]["delay"], 0)
        # But should have a valid date itself
        self.assertIsNotNone(result[1].get("date_utc"))

    def test_ported_string_handles_header_object(self):
        """
        Test that ported_string can accept an email.header.Header object
        and return a decoded string without crashing.
        """
        from email.header import Header

        raw_val = 'attachment;\r\nfilename="Just a text – 2026.pdf'
        header_obj = Header(raw_val, charset="utf-8")
        result = ported_string(header_obj)
        self.assertIsInstance(result, str)
        self.assertEqual(result, raw_val)

    def test_get_addresses_handles_header_object(self):
        """
        Test that get_addresses accepts an email.header.Header instance
        without raising AttributeError on `.strip()`.

        Regression for the case where Message.get(name) returns a Header
        for address headers containing RFC 2047 encoded-words (e.g.
        non-ASCII display names like ``=?utf-8?q?=C3=81lp=C3=A1m_Longsom?=``).
        Before the fix, this raised:

            AttributeError: 'Header' object has no attribute 'strip'
        """
        from email.header import Header

        header_obj = Header("Álpám Longsom", charset="utf-8")
        header_obj.append(" <recipient@example.com>", charset="us-ascii")
        result = get_addresses(header_obj)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 1)
        display_name, addr = result[0]
        self.assertEqual(addr, "recipient@example.com")
        # get_addresses returns encoded-word form for the display name.
        # Decoding to Unicode happens in core.py via decode_header_part.
        self.assertEqual(display_name, "Álpám Longsom")

    def test_get_addresses_handles_unknown_8bit_header_object(self):
        """
        Regression for real-world unknown-8bit encoded-word headers.
        Address parsing must not treat the encoded-word token itself as
        the address.
        """
        from email.header import Header

        encoded_name = "=?unknown-8bit?b?w4FscMOhbSBMb25nc29t?="
        header_obj = Header()
        header_obj.append(encoded_name, charset="us-ascii")
        header_obj.append(" <recipient@example.com>", charset="us-ascii")

        result = get_addresses(header_obj)
        self.assertEqual(result, [("Álpám Longsom", "recipient@example.com")])

    def test_get_addresses_header_object_with_lone_surrogate(self):
        """
        GHSA-62rp-xp3j-hv8g: the unknown-8bit Header the email package
        builds for a str value holding a lone surrogate refuses to encode.
        The text it holds is read instead and the surrogate stays evidence.
        """
        import email
        from email.header import Header

        message = email.message_from_string(
            "From: \ud800 <a@b.example>\r\n\r\n"
        )
        header_obj = message["From"]
        self.assertIsInstance(header_obj, Header)
        with self.assertRaises(UnicodeEncodeError):
            str(header_obj)

        defects = []
        result = get_addresses(header_obj, defects=defects)
        self.assertEqual(result, [("\\ud800", "a@b.example")])
        self.assertEqual(defects[0]["reason"], "invalid-utf8")
        self.assertEqual(defects[0]["raw"], "\\ud800 <a@b.example>")

    def test_get_addresses_reads_surrogateescaped_octets(self):
        """
        A raw value from BytesParser carries valid UTF-8 as escaped octets;
        they decode, while an octet that is not UTF-8 stays visible.
        """
        defects = []
        result = get_addresses(
            "Caf\udcc3\udca9 <a@b.example>, Bad\udcff <c@d.example>",
            defects=defects,
        )
        self.assertEqual(
            result, [("Café", "a@b.example"), ("Bad\\udcff", "c@d.example")]
        )
        self.assertEqual(
            [(d["reason"], d["raw"]) for d in defects],
            [("invalid-utf8", " Bad\\udcff <c@d.example>")],
        )

    def test_get_addresses_handles_none(self):
        """
        Test that get_addresses returns an empty list when given None,
        rather than crashing on attribute access.
        """
        self.assertEqual(get_addresses(None), [])

    def test_get_addresses_plain_string_unchanged(self):
        """
        Test that the existing plain-string path still works. This guards
        against accidentally regressing the common case while adding
        Header / None handling.
        """
        result = get_addresses("Plain Name <plain@example.com>")
        self.assertEqual(result, [("Plain Name", "plain@example.com")])

    def test_mailparser_from_bytes_preserves_unicode_display_name(self):
        """
        Regression: Header objects from Message.get(name) must round-trip
        through get_addresses() without introducing replacement characters.

        The parser should expose the decoded Unicode display name on
        MailParser.to.
        """
        from mailparser.core import MailParser

        raw_email = (
            b"From: Sender <sender@example.com>\r\n"
            b"To: =?utf-8?b?w4FscMOhbSBMb25nc29t?= <recipient@example.com>\r\n"
            b"Subject: Test\r\n"
            b"Date: Tue, 12 May 2026 18:00:00 +0000\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"\r\n"
            b"hello\r\n"
        )

        mail = MailParser.from_bytes(raw_email)
        self.assertEqual(mail.to, [("Álpám Longsom", "recipient@example.com")])

    def test_mailparser_from_bytes_unknown_8bit_display_name(self):
        """
        End-to-end regression for unknown-8bit encoded-word in To header.
        """
        from mailparser.core import MailParser

        raw_email = (
            b"From: Sender <sender@example.com>\r\n"
            b"To: =?unknown-8bit?b?w4FscMOhbSBMb25nc29t?= "
            b"<recipient@example.com>\r\n"
            b"Subject: Test\r\n"
            b"Date: Tue, 12 May 2026 18:00:00 +0000\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"\r\n"
            b"hello\r\n"
        )

        mail = MailParser.from_bytes(raw_email)
        self.assertEqual(mail.to, [("Álpám Longsom", "recipient@example.com")])

    def test_parse_received_envelope_from_with_angle_brackets(self):
        """Test utils.py:294-296 — envelope-from clause with
        angle-bracket match"""
        # When envelope-from keyword is present AND its value has angle
        # brackets, _ENVELOPE_FROM_RE.search() succeeds and line 296 runs.
        received = (
            "from mail.example.com by mx.example.org"
            " envelope-from <sender@example.com>"
            "; Mon, 01 Jan 2024 00:00:00 +0000"
        )
        result = parse_received(received)
        self.assertIsInstance(result, dict)
        self.assertEqual(result.get("envelope_from"), "sender@example.com")

    def test_parse_received_envelope_from_no_angle_brackets(self):
        """Test utils.py:294-296 — envelope-from clause with no
        angle-bracket match"""
        # When the envelope-from keyword is present but its value has no
        # angle brackets, _ENVELOPE_FROM_RE.search() returns None and the
        # if-branch (line 295) is skipped, leaving no envelope_from key.
        received = (
            "from mail.example.com by mx.example.org"
            " envelope-from no-brackets-here"
            "; Mon, 01 Jan 2024 00:00:00 +0000"
        )
        result = parse_received(received)
        # The parser should succeed (other clauses are present)
        self.assertIsInstance(result, dict)
        # envelope_from must NOT be set because there were no angle brackets
        self.assertNotIn("envelope_from", result)

    def test_parse_received_envelope_from_in_clause_no_angle_brackets(self):
        """Test utils.py:322->313 — inline envelope-from without angle
        brackets"""
        # Step 3 of parse_received searches clause values for "envelope-from"
        # text, then applies _ENVELOPE_FROM_RE.  When the keyword appears but
        # has no <…>, the inner `if m:` at line 322 is False and the key is
        # not added.
        received = (
            "from mail.example.com"
            " by mx.example.org (envelope-from no-angle-bracket)"
            "; Mon, 01 Jan 2024 00:00:00 +0000"
        )
        result = parse_received(received)
        self.assertIsInstance(result, dict)
        # envelope_from must NOT be set
        self.assertNotIn("envelope_from", result)

    def test_get_addresses_non_str_non_header(self):
        """get_addresses coerces unexpected types via str() (utils.py:135)"""
        result = get_addresses(42)  # type: ignore[arg-type]
        self.assertIsInstance(result, list)

    def test_get_addresses_fallback_regex_bare_email(self):
        """fallback regex matches bare email (utils.py:149-150)"""
        with patch(
            "mailparser.utils.email.utils.getaddresses",
            return_value=[("", "")],
        ):
            result = get_addresses("user@example.com")
        self.assertEqual(result, [("", "user@example.com")])

    def test_get_addresses_fallback_regex_quoted_name(self):
        """fallback regex matches quoted-name format (utils.py:145-146)"""
        with patch(
            "mailparser.utils.email.utils.getaddresses",
            return_value=[("", "")],
        ):
            result = get_addresses('"Quoted Name" <user@example.com>')
        self.assertEqual(result, [("Quoted Name", "user@example.com")])

    def test_get_addresses_fallback_regex_any_name(self):
        """fallback regex matches any-name format (utils.py:147-148)"""
        with patch(
            "mailparser.utils.email.utils.getaddresses",
            return_value=[("", "")],
        ):
            result = get_addresses("Any Name <user@example.com>")
        self.assertEqual(result, [("Any Name", "user@example.com")])

    def test_get_addresses_fallback_regex_no_matches(self):
        """fallback regex finds no addresses, falls through to return parsed"""
        with patch(
            "mailparser.utils.email.utils.getaddresses",
            return_value=[("", "")],
        ):
            result = get_addresses("not an email address at all")
        self.assertEqual(result, [("", "")])

    def test_get_addresses_fallback_quoted_name_with_comma(self):
        """Fallback keeps a comma that lives inside a quoted display name."""
        with patch(
            "mailparser.utils.email.utils.getaddresses",
            return_value=[("", "")],
        ):
            result = get_addresses('"Last, First" <user@example.com>')
        self.assertEqual(result, [("Last, First", "user@example.com")])

    def test_get_addresses_fallback_email_as_name_space_padding_is_linear(
        self,
    ):
        """Structural recovery must scan padded display names linearly."""
        header = "alice@example.com <bob@example.com>" + " " * 2000
        with bounded_address_work(len(header)):
            result = get_addresses(header)
        self.assertEqual(result, [("alice@example.com", "bob@example.com")])

    def test_get_addresses_fallback_angle_padding_is_linear(self):
        """Unclosed angles must remain evidence with bounded scan work."""
        with bounded_address_work(40000):
            result = get_addresses("<" * 40000)
        self.assertTrue(all(not addr for _, addr in result))

    def test_get_addresses_without_strict_parameter(self):
        """
        Regression for parsedmarc #808: get_addresses must not pass the
        ``strict`` keyword unconditionally to email.utils.getaddresses.

        The ``strict`` parameter was added to ``email.utils.getaddresses`` in
        Python 3.13 (and backported only to later security patch releases of
        3.9-3.12). mail-parser targets Python 3.9 and later, so on
        an earlier patch release (e.g. CPython 3.11.3) the call raised::

            TypeError: getaddresses() got an unexpected keyword
            argument 'strict'

        Here we simulate a pre-3.13 interpreter: the feature-detection flag
        is forced off and ``getaddresses`` is replaced by a function whose
        signature lacks ``strict``, so passing the keyword would raise the
        reported TypeError. The address must still be parsed.
        """
        real_getaddresses = email.utils.getaddresses

        def legacy_getaddresses(fieldvalues):
            """Mimic the pre-3.13 signature that lacks ``strict``."""
            return real_getaddresses(fieldvalues)

        with (
            patch("mailparser.utils._GETADDRESSES_SUPPORTS_STRICT", False),
            patch(
                "mailparser.utils.email.utils.getaddresses",
                new=legacy_getaddresses,
            ),
        ):
            result = get_addresses("Plain Name <plain@example.com>")

        self.assertEqual(result, [("Plain Name", "plain@example.com")])

    def test_get_addresses_strict_detection_matches_interpreter(self):
        """
        The feature-detection flag must reflect the running interpreter, so
        that ``strict=True`` is still used wherever it is available.
        """
        self.assertEqual(
            _GETADDRESSES_SUPPORTS_STRICT,
            "strict" in inspect.signature(email.utils.getaddresses).parameters,
        )

    def test_parse_received_sendgrid_date(self):
        """parse_received extracts SendGrid non-standard date
        (utils.py:389-390)"""
        received = (
            "from sendgrid.net by mx.example.com with SMTP"
            " 2024-01-15 10:30:45.123456789 +0000 UTC m=+1234.567890123"
        )
        result = parse_received(received)
        self.assertIn("date", result)
        self.assertIn("2024-01-15", result["date"])

    def test_parse_received_for_clause(self):
        """parse_received captures 'for' clause (utils.py:411)"""
        received = (
            "from mail.example.com by mx.example.com"
            " for <user@example.com>; Mon, 15 Jan 2024 10:30:45 +0000"
        )
        result = parse_received(received)
        self.assertIn("for", result)
        self.assertIn("user@example.com", result["for"])

    def test_parse_received_envelope_from_embedded_in_clause(self):
        """parse_received extracts envelope-from embedded in clause value"""
        received = (
            "from mail.example.com (envelope-from <sender@example.com>)"
            " by mx.example.com; Mon, 15 Jan 2024 10:30:45 +0000"
        )
        result = parse_received(received)
        self.assertEqual(result.get("envelope_from"), "sender@example.com")
