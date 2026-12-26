"""Shared public input routes for UTF-8 message fixtures."""

import io

import mailparser

PARSE_ROUTES = ("string", "bytes", "file", "text-stream", "binary-stream")


def parse_route(raw, route, path):
    """Return a parsed message from text or bytes via a named route.

    Only the file route writes the fixture to path. An unknown route
    raises ValueError so a misspelling cannot select a fallback.
    """
    if route in ("string", "text-stream"):
        text = raw if isinstance(raw, str) else raw.decode("utf-8")
        if route == "string":
            return mailparser.parse_from_string(text)
        return mailparser.parse_from_file_obj(io.StringIO(text))
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if route == "bytes":
        return mailparser.parse_from_bytes(data)
    if route == "binary-stream":
        return mailparser.parse_from_file_obj(io.BytesIO(data))
    if route == "file":
        path.write_bytes(data)
        return mailparser.parse_from_file(path)
    raise ValueError(f"Unknown parse route {route!r}")
