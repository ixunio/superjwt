"""Recognize what is a key by its format, to refuse it as an HMAC secret: anyone who has the
public key could sign with it."""

import base64
import re
from collections.abc import Iterator

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization


# what a text editor can leave before the content of a file: UTF-8 byte order mark and spaces
BLANKS = b"\xef\xbb\xbf \t\r\n\v\f\x00"
_AROUND_A_KEY = BLANKS + b"\"'" + b"\xff\xfe"  # quotes, and the byte order mark of UTF-16

# the size of an ML-DSA public key alone, the 'pub' of a JWK. No secret needs to be that long
_ML_DSA_PUBLIC_KEY_BYTES = (1312, 1952, 2592)

# what the identifier of an ML-DSA algorithm starts with, in a key in DER format
_ML_DSA_IDENTIFIER = bytes.fromhex("06096086480165030403")


def describe_key(secret: bytes) -> str | None:
    """Say what a secret is, if it is recognized as a key of another kind.

    This guards against a mistake, in the formats in which such a key is usually stored or
    published: PEM, DER, OpenSSH and JWK, as they are, in Base64 or in UTF-16. Some cannot be
    recognized, such as the 32 bytes of an Ed25519 key alone, which look like a secret.
    """
    for reading in _get_readings(secret):
        if is_pem_format(reading) or is_ssh_key(reading) or is_der_key(reading):
            return "an asymmetric key or x509 certificate"
        if len(reading) in _ML_DSA_PUBLIC_KEY_BYTES and not reading.isascii():
            return "as long as an ML-DSA public key"
        if is_jwk_format(reading):
            return "the JSON text of a JWK or of a set of JWKs"
    return None


def _get_readings(data: bytes) -> Iterator[bytes]:
    """Get a secret as it is, and what it contains if it is the content of a key file with
    something around it, in UTF-16, or in Base64, once or twice."""
    for _ in range(3):
        # without its zeros, UTF-16 is the same text as ASCII
        text = data.replace(b"\x00", b"").strip(_AROUND_A_KEY)
        yield from {data, data.lstrip(_AROUND_A_KEY), text}  # often the same
        # many environment variables have a backslash and an "n" for the end of a line
        encoded = b"".join(text.replace(b"\\r", b"").replace(b"\\n", b"").split())
        encoded = encoded.rstrip(b"=").replace(b"-", b"+").replace(b"_", b"/")
        try:
            data = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), validate=True)
        except ValueError:
            return


# The marker alone, wherever it is and whatever follows it. cryptography loads a PEM text in
# many layouts: without line ends, with spaces before the end marker, or after other lines. A
# pattern that describes them misses one some day, and a public key becomes an HMAC secret
# (as in PyJWT, GHSA-ffc3-869f-jxw9). SSH2 keys have four dashes and a space.
_PEM_RE = re.compile(rb"----[- ]BEGIN [A-Z0-9 ]+[- ]----")


def is_pem_format(key: bytes) -> bool:
    """Return True if key is a PEM text, or looks like one."""
    return b"BEGIN " in key and _PEM_RE.search(key) is not None


# Based on https://github.com/pyca/cryptography/blob/bcb70852d577b3f490f015378c75cba74986297b/src/cryptography/hazmat/primitives/serialization/ssh.py#L40-L46
_SSH_KEY_FORMATS = (
    b"ssh-ed25519",
    b"ssh-rsa",
    b"ssh-dss",
    b"ecdsa-sha2-nistp256",
    b"ecdsa-sha2-nistp384",
    b"ecdsa-sha2-nistp521",
    b"ssh-mldsa",  # the start of several types, such as ssh-mldsa44-ed25519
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
    """Return True if key is, or contains, a key in the format of OpenSSH."""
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
    if len(data) < header + length:  # most secrets that start with a "0"
        return False
    data = data[: header + length]
    # cryptography does not read the private keys that OpenSSL writes by default
    if _ML_DSA_IDENTIFIER in data[:32]:
        return True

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


# The member that every JWK has, or the one of a set. Also as Python writes a dict, and in a
# JSON text, where a quote has a backslash before it.
_JWK_RE = re.compile(rb"""["']kty\\?["']\s*:|["']keys\\?["']\s*:\s*\[""")


def is_jwk_format(key: bytes) -> bool:
    """Return True if key is the JSON text of a JWK or of a set of JWKs (RFC 7517)."""
    return key.lstrip(BLANKS).startswith((b"{", b"[")) and _JWK_RE.search(key) is not None
