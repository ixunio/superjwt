"""Text, JSON, Base64url and dates: what the other modules share."""

import base64
import binascii
import json
import math
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from pydantic_core import to_json


def trim_str(s: str, max_length: int = 200) -> str:
    if len(s) <= max_length:
        return s
    return s[:max_length] + "..."


def describe_value(value: object, max_length: int = 32) -> str:
    """Describe in an error a value that comes from outside: short, and on one line."""
    if value is None or isinstance(value, str):
        return repr(value if value is None else trim_str(value, max_length))
    return f"value of type {type(value).__name__}"


MAX_SHOWN_ERRORS = 10  # a list of a token can have thousands of wrong items

# the messages of pydantic that have the value
_MESSAGES_WITHOUT_VALUE = {
    "union_tag_invalid": "Input tag is not one of the expected tags",
    "byte_size_unit": "Input has an unknown unit of bytes",
}


def pydantic_validation_errors_to_str(
    validation_errors: Sequence[Mapping[str, Any]],
) -> str:
    """Describe validation errors without the values, which can be personal data."""
    lines = []
    for error in validation_errors[:MAX_SHOWN_ERRORS]:
        message = _MESSAGES_WITHOUT_VALUE.get(error["type"]) or trim_str(error["msg"])
        place = f"{trim_str(str(error['loc']), 64)} -> " if error["loc"] else ""
        lines.append(f"{place}validation failed ({error['type']}): {message}")
    if len(validation_errors) > MAX_SHOWN_ERRORS:
        lines.append(f"and {len(validation_errors) - MAX_SHOWN_ERRORS} other errors")
    return "\n".join(lines)


def as_bytes(s: str | bytes) -> bytes:
    if isinstance(s, str):
        return s.encode("utf-8")
    if isinstance(s, bytes):
        return s
    raise TypeError(f"Expected str or bytes, not {type(s).__name__}")


def can_be_utf8(s: str) -> bool:
    """Return False for a text with a lone surrogate."""
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _refuse_json_constant(name: str) -> None:
    raise ValueError(f"{name} is not valid in JSON")


def _refuse_repeated_names(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    decoded = dict(pairs)
    if len(decoded) != len(pairs):
        raise ValueError("A name is repeated in a JSON object")
    return decoded


def _read_json_float(text: str) -> float:
    value = float(text)
    if math.isinf(value):  # as 1e999
        raise ValueError("A number is too large")
    return value


_json_decoder = json.JSONDecoder(
    parse_constant=_refuse_json_constant, parse_float=_read_json_float
)
_json_unique_names_decoder = json.JSONDecoder(
    parse_constant=_refuse_json_constant,
    parse_float=_read_json_float,
    object_pairs_hook=_refuse_repeated_names,
)
_SURROGATE_ESCAPE_RE = re.compile(r"\\u[dD][89a-fA-F]")


def dump_json_object(data: dict[str, Any]) -> str:
    """Write a JSON object as pydantic does for a model, so as encode() does.

    A value that JSON does not have, such as a datetime, raises a ValueError.
    """
    try:
        json.dumps(data, allow_nan=False)  # to_json() would write a datetime as a text
        return to_json(data).decode("utf-8")
    except (TypeError, RecursionError) as e:
        raise ValueError(str(e)) from None


def parse_json_object(data: bytes, unique_names: bool = False) -> dict[str, Any]:
    """Read a JSON object that comes from outside. Any fault in it raises a ValueError, or a
    TypeError if it is not an object.

    Stricter than json.loads(): only UTF-8 is read (RFC 7515, section 2), not UTF-16 or
    UTF-32. NaN and Infinity are refused, and a lone surrogate too: Python cannot write such
    a text anywhere. With unique_names, a repeated name is refused; otherwise
    the last one is used.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        # not chained: this error holds the whole text
        raise ValueError("JSON is not in UTF-8") from None
    try:
        decoded = (_json_unique_names_decoder if unique_names else _json_decoder).decode(
            text
        )
        if _SURROGATE_ESCAPE_RE.search(text) and not can_be_utf8(
            json.dumps(decoded, ensure_ascii=False)
        ):
            raise ValueError("JSON has a lone surrogate")
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None
    if not isinstance(decoded, dict):
        raise TypeError("JSON does not result in a mapping")
    return decoded


def urlsafe_b64decode(s: bytes) -> bytes:
    """Decode the only spelling of Base64url that a token can use (RFC 7515, section 2).

    Padding is refused. With it, one token could be written in several ways, and a list of
    revoked tokens would only know one of them.
    """
    if b"+" in s or b"/" in s or b"=" in s:
        raise binascii.Error("Not a character of Base64url")

    pad = -len(s) % 4
    if pad == 3:
        raise binascii.Error("Wrong length")
    # the last character has some unused bits, which must be zero
    if (pad == 1 and s[-1] not in b"AEIMQUYcgkosw048") or (
        pad == 2 and s[-1] not in b"AQgw"
    ):
        raise binascii.Error("Unused bits are not zero")

    return base64.b64decode(s + b"=" * pad, b"-_", validate=True)


def urlsafe_b64encode(s: bytes) -> bytes:
    return base64.urlsafe_b64encode(s).rstrip(b"=")


def _get_timestamp(date: object) -> float:
    if isinstance(date, datetime):
        return date.timestamp()
    if isinstance(date, (int, float)) and not isinstance(date, bool):
        try:
            timestamp = float(date)
        except OverflowError:
            timestamp = math.inf
        if math.isfinite(timestamp):
            return timestamp
    raise ValueError("Date must be a datetime or a finite number of seconds")


def seconds_between(end: datetime | float | int, start: datetime | float | int) -> float:
    """Get the seconds from one date to another, given as datetimes or as timestamps.

    A model of the caller can give another type to a date of a token: anything that is not a
    date raises a ValueError, which refuses the token.
    """
    return _get_timestamp(end) - _get_timestamp(start)
