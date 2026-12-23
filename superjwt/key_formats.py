"""Recognize what is a key by its format, to refuse it as an HMAC secret: anyone who has the
public key could sign with it."""

import base64
import re

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization


# what a text editor can leave before the content of a file: UTF-8 byte order mark and spaces
BLANKS = b"\xef\xbb\xbf \t\r\n\v\f\x00"
_AROUND_A_KEY = BLANKS + b"\"'"


def describe_key(secret: bytes) -> str | None:
    """Say what a secret is, if it is recognized as a key of another kind.

    This protects from a mistake, in the formats in which such a key is usually stored or
    published: PEM, DER, OpenSSH and JWK, as they are or in Base64. Some cannot be recognized,
    such as the 32 bytes of an Ed25519 key alone, which look like a secret.
    """
    for reading in _get_readings(secret):
        if is_pem_format(reading) or is_ssh_key(reading) or is_der_key(reading):
            return "an asymmetric key or x509 certificate"
        if is_jwk_format(reading):
            return "the JSON text of a JWK or of a set of JWKs"
    return None


def _get_readings(data: bytes) -> list[bytes]:
    """Get a secret as it is, and what is inside if it is the content of a key file with
    something around it, in UTF-16, or in Base64 as in many environment variables."""
    text = data
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", "ignore").encode("utf-8", "ignore")
    text = text.lstrip(_AROUND_A_KEY)
    readings = [data] if text == data else [data, text]
    encoded = b"".join(text.rstrip(_AROUND_A_KEY).split()).rstrip(b"=")
    try:
        decoded = base64.b64decode(
            encoded.replace(b"-", b"+").replace(b"_", b"/") + b"=" * (-len(encoded) % 4),
            validate=True,
        )
    except ValueError:
        return readings
    return [*readings, decoded]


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

# What the blob contains: the length of the key type on 4 bytes, then the key type.
_SSH_BLOB_RE = re.compile(
    rb"\x00\x00\x00[\x00-\xff](?:sk-)?(?:" + b"|".join(_SSH_KEY_FORMATS) + rb")"
)


def is_ssh_key(key: bytes) -> bool:
    if b"ssh-" not in key and b"ecdsa-" not in key:
        return False
    return (
        key.lstrip(BLANKS).startswith(_SSH_KEY_FORMATS)
        or _SSH_KEY_RE.search(key) is not None
        or _SSH_BLOB_RE.search(key) is not None
    )


def is_der_key(data: bytes) -> bool:
    """Return True if data is an asymmetric key or an x509 certificate in DER format."""
    if len(data) < 2 or data[0] != 0x30:  # not an ASN.1 SEQUENCE
        return False

    # ignore what follows the SEQUENCE, like the end of line of a text file
    header, length = 2, data[1]
    if length & 0x80:
        header += length & 0x7F
        length = int.from_bytes(data[2:header], "big")
    data = data[: header + length]

    from cryptography import x509  # slow to import

    def load_private_key(data: bytes) -> object:
        return serialization.load_der_private_key(data, password=None)

    for load in (
        serialization.load_der_public_key,
        load_private_key,
        x509.load_der_x509_certificate,
        x509.load_der_x509_csr,
    ):
        try:
            load(data)
        except ValueError:
            continue
        except UnsupportedAlgorithm:  # a key, of a type that cryptography does not have
            pass
        except TypeError:  # a private key encrypted with a password
            pass
        return True
    return False


# the member that every JWK has, or the one of a set, also as Python writes a dict
_JWK_RE = re.compile(rb"""["']kty["']\s*:|["']keys["']\s*:\s*\[""")


def is_jwk_format(key: bytes) -> bool:
    """Return True if key is the JSON text of a JWK or of a set of JWKs (RFC 7517)."""
    return key.lstrip(BLANKS).startswith((b"{", b"[")) and _JWK_RE.search(key) is not None
