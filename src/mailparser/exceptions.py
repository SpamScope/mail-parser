#!/usr/bin/env python

"""
Copyright 2018 Fedele Mantuano (https://www.linkedin.com/in/fmantuano/)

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

__all__ = (
    "MailParserError",
    "MailParserOutlookError",
    "MailParserEnvironmentError",
    "MailParserOSError",
    "MailParserPathError",
    "MailParserReceivedParsingError",
    "MailParserRecursionError",
    "MailParserUnexpectedError",
)


class MailParserError(Exception):
    """
    Base MailParser Exception
    """

    pass


class MailParserOutlookError(MailParserError):
    """
    Raised when there is an error with Outlook integration
    """

    pass


class MailParserEnvironmentError(MailParserError):
    """
    Raised when the environment is not correct
    """

    pass


class MailParserOSError(MailParserError):
    """
    Raised when there is an OS error
    """

    pass


class MailParserPathError(MailParserError):
    """
    Raised when an attachment would be written outside the output directory.

    This is a containment failure, not a per-attachment problem, so it keeps
    its own type: ``write_attachments()`` skips individual attachments that
    cannot be decoded or written, but must never swallow this one.
    """

    pass


class MailParserReceivedParsingError(MailParserError):
    """
    Raised when a received header cannot be parsed
    """

    pass


class MailParserRecursionError(MailParserError):
    """
    Raised when a message is nested too deeply to parse or to flatten.

    Deeply nested ``multipart/*`` structures make Python's ``email`` parser
    exceed the interpreter recursion limit.  Converting the resulting
    ``RecursionError`` into this ``MailParserError`` subclass keeps the crash
    inside the documented exception hierarchy so callers can handle a hostile
    "multipart bomb" instead of the worker dying on an unexpected exception.

    The generator behind ``message_as_string`` recurses more per nesting
    level than the parser, so a message that parsed can still raise this
    error when it is flattened.
    """

    pass


class MailParserUnexpectedError(MailParserError):
    """
    Raised when an unexpected exception escapes the parser on one message.

    A stdlib or parser bug triggered by a crafted message must not leave
    the documented exception hierarchy.  The original exception is the
    ``__cause__``; the text names its class and carries a bounded copy of
    its message, never a traceback.  It is the parser reporting a failure
    it could not interpret: file a public issue with the message.
    """

    pass
