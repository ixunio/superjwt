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


MAX_SHOWN_ERRORS = 10  # a list of a token can have thousands of wrong items


def pydantic_validation_errors_to_str(
    validation_errors: Sequence[Mapping[str, Any]],
) -> str:
    """Describe validation errors without the values, which can be personal data."""
    lines = []
    for error in validation_errors[:MAX_SHOWN_ERRORS]:
        # the only message of pydantic that has the value
        message = (
            "Input tag is not one of the expected tags"
            if error["type"] == "union_tag_invalid"
            else trim_str(error["msg"])
        )
        lines.append(
            f"{trim_str(str(error['loc']), 64)} -> " * bool(error["loc"])
            + f"validation failed ({error['type']}): {message}"
        )
    if len(validation_errors) > MAX_SHOWN_ERRORS:
        lines.append(f"and {len(validation_errors) - MAX_SHOWN_ERRORS} other errors")
    return "\n".join(lines)


def as_bytes(s: str | bytes) -> bytes:
    if isinstance(s, str):
        return s.encode("utf-8")
    if isinstance(s, bytes):
        return s
    raise TypeError("Expected str or bytes")


def can_be_utf8(s: str) -> bool:
    """Return False for a text with half of a surrogate pair."""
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

    A value that JSON does not have, such as a datetime, raises a TypeError or a ValueError.
    """
    json.dumps(data, allow_nan=False)  # to_json() would write a datetime as a text
    return to_json(data).decode("utf-8")


def parse_json_object(data: bytes, unique_names: bool = False) -> dict[str, Any]:
    """Read a JSON object that comes from outside. Any fault in it raises a ValueError.

    Stricter than json.loads(): only UTF-8 is read (RFC 7515, section 2), not UTF-16 or
    UTF-32. NaN and Infinity are refused, and half of a surrogate pair too: Python cannot
    write such a text anywhere. With unique_names, a repeated name is refused; otherwise
    the last one is used.
    """
    text = data.decode("utf-8")
    try:
        decoded = (_json_unique_names_decoder if unique_names else _json_decoder).decode(
            text
        )
        if _SURROGATE_ESCAPE_RE.search(text):
            json.dumps(decoded, ensure_ascii=False).encode("utf-8")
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


def encode_integer(num: int, bits: int) -> bytes:
    length = ((bits + 7) // 8) * 2
    padded_hex = f"{num:0{length}x}"
    return binascii.a2b_hex(padded_hex.encode("ascii"))


def decode_integer(s: bytes) -> int:
    return int(binascii.b2a_hex(s), 16)


# Based on https://github.com/hynek/pem/blob/7ad94db26b0bc21d10953f5dbad3acfdfacf57aa/src/pem/_core.py#L224-L252
_PEMS = {
    b"CERTIFICATE",
    b"X509 CERTIFICATE",
    b"TRUSTED CERTIFICATE",
    b"PRIVATE KEY",
    b"PUBLIC KEY",
    b"ENCRYPTED PRIVATE KEY",
    b"OPENSSH PRIVATE KEY",
    b"DSA PRIVATE KEY",
    b"RSA PRIVATE KEY",
    b"RSA PUBLIC KEY",
    b"EC PRIVATE KEY",
    b"DH PARAMETERS",
    b"NEW CERTIFICATE REQUEST",
    b"CERTIFICATE REQUEST",
    b"SSH2 PUBLIC KEY",
    b"SSH2 ENCRYPTED PRIVATE KEY",
    b"X509 CRL",
    b"PKCS7",
}

# Match BEGIN/END markers anywhere (lookahead allows overlapping markers) rather than
# requiring strict line layout: the cryptography loader accepts PEM variants (tab before
# END, CR-only line endings, single-line) that a layout-strict regex would miss, which
# would let a public key slip through as an HMAC secret (see GHSA-ffc3-869f-jxw9).
_PEM_MARKER_RE = re.compile(
    b"(?=(----[- ](BEGIN|END) (" + b"|".join(_PEMS) + b")[- ]----))"
)


def is_pem_format(key: bytes) -> bool:
    """Return True if key contains a BEGIN marker followed later by a matching END marker.

    Single O(n) pass, no regex backtracking.
    """
    if b"BEGIN" not in key:  # much faster than the regular expression
        return False
    begin_markers: dict[bytes, int] = {}
    for marker in _PEM_MARKER_RE.finditer(key):
        marker_type, label = marker.group(2), marker.group(3)
        if marker_type == b"BEGIN":
            begin_markers[label] = marker.start(1) + len(marker.group(1))
        elif label in begin_markers and begin_markers[label] < marker.start(1):
            return True
    return False


# Based on https://github.com/pyca/cryptography/blob/bcb70852d577b3f490f015378c75cba74986297b/src/cryptography/hazmat/primitives/serialization/ssh.py#L40-L46
_SSH_KEY_FORMATS = (
    b"ssh-ed25519",
    b"ssh-rsa",
    b"ssh-dss",
    b"ecdsa-sha2-nistp256",
    b"ecdsa-sha2-nistp384",
    b"ecdsa-sha2-nistp521",
)


# A key type followed by its Base64 blob, wherever it is in the text: a line of an
# authorized_keys file can start with options. The blob always starts with "AAAA", the
# length of the key type. Security keys have a type with a "sk-" prefix.
_SSH_KEY_RE = re.compile(
    rb"(?:^|\s)(?:sk-)?(?:" + b"|".join(_SSH_KEY_FORMATS) + rb")\S*\s+AAAA"
)

LEADING_BLANKS = b"\xef\xbb\xbf \t\r\n\v\f\x00"  # UTF-8 byte order mark and spaces


def strip_leading_blanks(data: bytes) -> bytes:
    """Remove what a text editor can leave before the content of a file."""
    return data.lstrip(LEADING_BLANKS)


# What the blob contains: the length of the key type on 4 bytes, then the key type.
_SSH_BLOB_RE = re.compile(
    rb"\x00\x00\x00[\x00-\xff](?:sk-)?(?:" + b"|".join(_SSH_KEY_FORMATS) + rb")"
)


def is_ssh_key(key: bytes) -> bool:
    if b"ssh-" not in key and b"ecdsa-" not in key:
        return False
    text = strip_leading_blanks(key)
    return (
        text.startswith(_SSH_KEY_FORMATS)
        or _SSH_KEY_RE.search(text) is not None
        or _SSH_BLOB_RE.search(key) is not None
    )


# the member that every JWK has, also as Python writes a dict
_JWK_TYPE_RE = re.compile(rb"""["']kty["']\s*:""")


def is_jwk_format(key: bytes) -> bool:
    """Return True if key is the JSON text of a JWK or of a set of JWKs (RFC 7517)."""
    key = strip_leading_blanks(key)
    if not key.startswith((b"{", b"[")):
        return False
    if _JWK_TYPE_RE.search(key) is not None:
        return True
    try:
        data = json.loads(key)
    except (ValueError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    return "kty" in data or isinstance(data.get("keys"), list)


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


def delta_datetime_timestamp(
    dt1: datetime | float | int, dt2: datetime | float | int
) -> float:
    """Return the difference in seconds between two datetime objects or timestamps.

    A model of the caller can give another type to a date of a token: anything else than a
    date raises a ValueError, which refuses the token.
    """
    return _get_timestamp(dt1) - _get_timestamp(dt2)
