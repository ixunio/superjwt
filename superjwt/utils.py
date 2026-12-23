import base64
import binascii
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any


def trim_str(s: str, max_length: int = 200) -> str:
    if len(s) <= max_length:
        return s
    return s[:max_length] + "..."


def pydantic_validation_errors_to_str(
    validation_errors: Sequence[Mapping[str, Any]],
) -> str:
    error = "\n".join(
        f"{trim_str(str(error['loc']), 64) if error['loc'] else ''} = "
        f"{trim_str(str(error['input'])) if error['type'] != 'missing' else 'Not found'} "
        f"-> validation failed ({error['type']}): {error['msg']}"
        for error in validation_errors
    )
    return error


def as_bytes(s: str | bytes) -> bytes:
    if isinstance(s, str):
        return s.encode("utf-8")
    if isinstance(s, bytes):
        return s
    raise TypeError("Expected str or bytes")


def urlsafe_b64decode(s: bytes) -> bytes:
    if b"+" in s or b"/" in s:
        raise binascii.Error

    pad = -len(s) % 4
    if pad == 3:
        raise binascii.Error

    safe_ending = (b"AEIMQUYcgkosw048", b"AQgw")
    if pad and s[-1] not in safe_ending[pad - 1]:
        raise binascii.Error

    s += b"=" * pad
    return base64.b64decode(s, b"-_", validate=True)


def urlsafe_b64encode(s: bytes) -> bytes:
    return base64.urlsafe_b64encode(s).rstrip(b"=")


def delta_datetime_timestamp(
    dt1: datetime | float | int, dt2: datetime | float | int
) -> float:
    """Return the absolute difference between two datetime objects or timestamps."""
    if isinstance(dt1, datetime):
        ts1 = dt1.timestamp()
    else:
        ts1 = float(dt1)

    if isinstance(dt2, datetime):
        ts2 = dt2.timestamp()
    else:
        ts2 = float(dt2)

    return ts1 - ts2
