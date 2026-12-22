"""Something public must never be accepted as an HMAC secret: anyone could sign with it."""

import base64
import json
import secrets
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID
from superjwt import Alg, OctKey, decode, encode
from superjwt.exceptions import InvalidKeyError
from superjwt.utils import urlsafe_b64encode


DER = serialization.Encoding.DER
SPKI = serialization.PublicFormat.SubjectPublicKeyInfo

PRIVATE_KEYS = {
    "rsa": rsa.generate_private_key(public_exponent=65537, key_size=2048),
    "p256": ec.generate_private_key(ec.SECP256R1()),
    "p384": ec.generate_private_key(ec.SECP384R1()),
    "p521": ec.generate_private_key(ec.SECP521R1()),
    "secp256k1": ec.generate_private_key(ec.SECP256K1()),
    "ed25519": ed25519.Ed25519PrivateKey.generate(),
    "ed448": ed448.Ed448PrivateKey.generate(),
}
OPENSSH_KEYS = ["rsa", "p256", "p384", "p521", "ed25519"]


def spki(name: str) -> bytes:
    return PRIVATE_KEYS[name].public_key().public_bytes(DER, SPKI)


def openssh(name: str) -> bytes:
    return (
        PRIVATE_KEYS[name]
        .public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    )


def pkcs1() -> bytes:
    return (
        PRIVATE_KEYS["rsa"]
        .public_key()
        .public_bytes(DER, serialization.PublicFormat.PKCS1)
    )


def pkcs8(password: bytes | None = None) -> bytes:
    return PRIVATE_KEYS["p256"].private_bytes(
        DER,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption(),
    )


def certificate() -> bytes:
    key = PRIVATE_KEYS["p256"]
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())  # type: ignore[arg-type]
        .public_bytes(DER)
    )


def refuse(secret: bytes) -> None:
    with pytest.raises(InvalidKeyError, match="should not be used as an HMAC secret"):
        OctKey.import_key(secret)
    # also when the key is given directly
    with pytest.raises(InvalidKeyError, match="should not be used as an HMAC secret"):
        decode(encode({}, "a" * 64, Alg.HS256), secret, Alg.HS256)


@pytest.mark.parametrize("name", PRIVATE_KEYS)
def test_der_public_key(name: str):
    refuse(spki(name))
    refuse(spki(name) + b"\n")


def test_other_der_keys():
    for data in (pkcs1(), pkcs8(), pkcs8(b"password"), certificate()):
        refuse(data)


@pytest.mark.parametrize("name", PRIVATE_KEYS)
def test_pem_body_without_its_markers(name: str):
    """Some identity providers show their public key like this."""
    body = base64.b64encode(spki(name))
    lines = b"\r\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    for data in (
        body,
        body.rstrip(b"="),
        lines + b"\r\n",
        base64.urlsafe_b64encode(spki(name)),
    ):
        refuse(data)


@pytest.mark.parametrize("name", OPENSSH_KEYS)
@pytest.mark.parametrize(
    "layout",
    [
        b"%s",
        b"%s user@host\n",
        b"\n %s",
        b"\xef\xbb\xbf%s",
        b'no-pty,command="/bin/true" %s user@host',
        b"# deploy key\n%s\n",
    ],
)
def test_openssh_public_key(name: str, layout: bytes):
    refuse(layout % openssh(name))


@pytest.mark.parametrize(
    "key_type",
    [
        b"sk-ssh-ed25519@openssh.com",
        b"sk-ecdsa-sha2-nistp256@openssh.com",
        b"ssh-ed25519-cert-v01@openssh.com",
    ],
)
def test_openssh_security_key_and_certificate(key_type: bytes):
    blob = base64.b64encode(len(key_type).to_bytes(4, "big") + key_type + b"\0" * 40)
    refuse(key_type + b" " + blob + b" user@host")


def test_jwk_and_jwks():
    public = PRIVATE_KEYS["ed25519"].public_key().public_bytes_raw()
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": urlsafe_b64encode(public).decode()}
    for document in (jwk, {"keys": [jwk]}, {"keys": []}, {"kty": "oct", "k": "AAAA"}):
        refuse(json.dumps(document).encode())
        refuse(b"\xef\xbb\xbf\n" + json.dumps(document, indent=2).encode())


@pytest.mark.parametrize(
    "make",
    [
        lambda: secrets.token_bytes(64),
        lambda: secrets.token_hex(32).encode(),
        lambda: base64.b64encode(secrets.token_bytes(64)),
        lambda: secrets.token_urlsafe(64).encode(),
        # what a key in DER format starts with
        lambda: b"\x30" + secrets.token_bytes(63),
        lambda: b"\x30\x3e" + secrets.token_bytes(62),
        lambda: b"\x30\x82\x00\x3c" + secrets.token_bytes(60),
        lambda: b"MIIB" + secrets.token_urlsafe(45).encode(),
    ],
)
def test_ordinary_secrets_are_accepted(make: Callable[[], bytes]):
    for _ in range(500):
        secret = make()
        assert OctKey.import_key(secret).private_key == secret


@pytest.mark.parametrize(
    "secret",
    [
        b'{"password": "a JSON text which is not a key"}',
        b"{not a JSON text, but long enough}",
        b"[" * 50_000,
        b'{"a":' * 50_000,
        b"the ssh-rsa key is not in this sentence",
        b"\x30\x84\xff\xff\xff\xff" + b"a" * 32,
        b"\x30\xff" + b"a" * 32,
        b"\x30" * 32,
    ],
)
def test_unusual_secrets_are_accepted(secret: bytes):
    assert OctKey.import_key(secret).private_key == secret


def test_guard_time_does_not_explode():
    for secret in (
        b"ssh-rsa " * 50_000,
        b" ssh-rsa" + b" " * 400_000,
        b"\n" * 400_000 + b"M" * 100_000,
        b"-----BEGIN PUBLIC KEY-----" * 15_000,
    ):
        start = time.perf_counter()
        try:
            OctKey.import_key(secret)
        except InvalidKeyError:
            pass
        assert time.perf_counter() - start < 1
