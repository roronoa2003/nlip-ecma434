"""Minimal NLIP message layer per ECMA-430 (NLIP) section 5/6.

An NLIP message is a JSON object = a first submessage {MessageType?, format,
subformat, content, submessages?}, where each submessage is {Label?, format,
subformat, content}. Field names are case-insensitive. Conforming end-points must
at least support format "text" with subformat "English" (clause 5.3); that's what
we use for the task/answer. "token" submessages carry conversation/authentication
state and must be echoed back (clause 6.2). "generic" is a private client/server
format, which we use to ferry the benchmark trace back out-of-band.
"""
from __future__ import annotations
import json
from typing import Any


def _get(d: dict, key: str, default: Any = None) -> Any:
    """Case-insensitive field lookup (ECMA-430: capitalization is not relevant)."""
    for k in d:
        if k.lower() == key.lower():
            return d[k]
    return default


def submessage(content: Any, format: str = "text", subformat: str = "English",
               label: str | None = None) -> dict:
    sm = {"format": format, "subformat": subformat, "content": content}
    if label is not None:
        sm["Label"] = label
    return sm


def token_submessage(prefix: str, value: str) -> dict:
    """A 'token' submessage (6.2). prefix is e.g. 'conversation' or 'authentication'."""
    return {"format": "token", "subformat": prefix, "content": value}


def message(content: Any, format: str = "text", subformat: str = "English",
            message_type: str = "data", submessages: list[dict] | None = None) -> dict:
    msg: dict = {"MessageType": message_type, "format": format,
                 "subformat": subformat, "content": content}
    if submessages:
        msg["submessages"] = submessages
    return msg


def dumps(msg: dict) -> str:
    return json.dumps(msg)


def loads(s: str) -> dict:
    return json.loads(s)


def content_of(msg: dict) -> Any:
    return _get(msg, "content", "")


def submessages_of(msg: dict) -> list[dict]:
    return _get(msg, "submessages", []) or []


def find_token(msg: dict, prefix: str) -> str | None:
    """Return the content of the first token submessage whose subformat starts
    with `prefix` (6.2), or None."""
    for sm in submessages_of(msg):
        if str(_get(sm, "format", "")).lower() == "token" and \
                str(_get(sm, "subformat", "")).lower().startswith(prefix.lower()):
            return _get(sm, "content")
    return None
