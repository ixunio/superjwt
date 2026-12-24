"""Something public must never be accepted as an HMAC secret: anyone could sign with it."""

import base64
import json
import secrets
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID

from superjwt import Alg, ECKey, OctKey, decode, encode, export_jwk
from superjwt.exceptions import InvalidKeyError
from superjwt.utils import urlsafe_b64encode


VECTORS = Path(__file__).parent / "vectors"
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
    "ml-dsa-44": mldsa.MLDSA44PrivateKey.generate(),
    "ml-dsa-65": mldsa.MLDSA65PrivateKey.generate(),
    "ml-dsa-87": mldsa.MLDSA87PrivateKey.generate(),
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
    now = datetime.now(UTC)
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
    with pytest.raises(InvalidKeyError, match="must not be used as an HMAC secret"):
        OctKey.import_key(secret)
    # also when the key is given directly
    with pytest.raises(InvalidKeyError, match="must not be used as an HMAC secret"):
        decode(encode({}, "a" * 64, Alg.HS256), secret, Alg.HS256)


@pytest.mark.parametrize("name", PRIVATE_KEYS)
def test_der_public_key(name: str):
    refuse(spki(name))
    refuse(spki(name) + b"\n")


@pytest.mark.parametrize("name", ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"])
def test_ml_dsa_public_key_alone(name: str):
    """The 'pub' of a JWK: it is much longer than any secret."""
    raw = PRIVATE_KEYS[name].public_key().public_bytes_raw()
    refuse(raw)
    refuse(urlsafe_b64encode(raw))
    refuse(base64.b64encode(raw) + b"\n")


def test_long_secrets_are_accepted():
    """A text, or another size, is not an ML-DSA public key."""
    for size in (1312, 1952, 2592):
        for secret in (b"\xaa" * (size - 1), b"\xaa" * (size + 1), b"a?" * (size // 2)):
            assert OctKey.import_key(secret).private_key == secret
        assert len(OctKey.generate(size // 2).private_key) == size


@pytest.mark.parametrize("name", ["openssl_ml_dsa_44", "openssl_ml_dsa_44_seed"])
def test_ml_dsa_private_key_of_openssl(name: str):
    """In both forms, also in the one that cryptography does not read."""
    pem = (VECTORS / f"{name}.pem").read_bytes()
    body = b"".join(pem.splitlines()[1:-1])
    for data in (pem, body, base64.b64decode(body), base64.b64encode(pem)):
        refuse(data)


def certificate_request() -> bytes:
    key = PRIVATE_KEYS["p256"]
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .sign(key, hashes.SHA256())  # type: ignore[arg-type]
        .public_bytes(DER)
    )


def test_other_der_keys():
    for data in (
        pkcs1(),
        pkcs8(),
        pkcs8(b"password"),
        certificate(),
        certificate_request(),
    ):
        refuse(data)


# a public key of a type that cryptography does not have
SM2 = (
    "MFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAEml1fTDhy3qFNX2AHyPEtvmsG6WJ9"
    "ROpGNJklkdP5XXmMpoLaqIoaOiNBWSKJ0P7sr46eUAauu4QEy7DdGwVN5w=="
)


def test_key_of_an_unsupported_type():
    refuse(SM2.encode())
    refuse(base64.b64decode(SM2))
    pem = f"-----BEGIN PUBLIC KEY-----\n{SM2}\n-----END PUBLIC KEY-----\n"
    refuse(pem.encode())
    with pytest.raises(InvalidKeyError, match="Unable to parse"):
        decode("a.b.c", pem, Alg.ES256)


def as_pem(data: bytes, label: bytes) -> bytes:
    body = base64.encodebytes(data)
    return b"-----BEGIN %s-----\n%s-----END %s-----\n" % (label, body, label)


@pytest.mark.parametrize("label", [b"PUBLIC KEY", b"X509 CERTIFICATE", b"PKCS7"])
def test_pem_labels(label: bytes):
    refuse(as_pem(spki("p256"), label))


@pytest.mark.parametrize(
    "file",
    [
        pytest.param(as_pem(spki("p256"), b"PUBLIC KEY"), id="pem"),
        pytest.param(as_pem(certificate(), b"CERTIFICATE"), id="certificate"),
        pytest.param(openssh("ed25519") + b" user@host\n", id="openssh"),
        pytest.param(b'{"kty": "EC", "crv": "P-256", "x": "A"}\n', id="jwk"),
        pytest.param(b'{"keys":[{"kty":"RSA","n":"A","e":"AQAB"}]}', id="jwks"),
    ],
)
def test_content_of_a_key_file_stored_in_another_way(file: bytes):
    """Files with several lines are often stored in Base64 in an environment variable."""
    encoded = base64.b64encode(file)
    for data in (
        file,
        encoded,
        encoded.rstrip(b"="),
        base64.encodebytes(file),
        base64.urlsafe_b64encode(file),
        b'"%s"\n' % encoded,
        b"\n" + file,
        b"\xef\xbb\xbf" + file,
        b"\xff\xfe" + file.decode().encode("utf-16-le"),
        b"\xfe\xff" + file.decode().encode("utf-16-be"),
        b"\xff\xfe" + encoded.decode().encode("utf-16-le"),
    ):
        refuse(data)


def test_openssh_key_without_its_type():
    for name in OPENSSH_KEYS:
        refuse(openssh(name).split()[1])


def test_der_key_after_an_end_of_line():
    refuse(b"\n" + spki("p256"))
    refuse(b"'" + base64.b64encode(spki("p256")) + b"'")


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
        b"ssh-mldsa44-ed25519",
        b"ssh-mldsa-65",
    ],
)
def test_openssh_security_key_and_certificate(key_type: bytes):
    blob = base64.b64encode(len(key_type).to_bytes(4, "big") + key_type + b"\0" * 40)
    refuse(key_type + b" " + blob + b" user@host")


def test_jwk_and_jwks():
    public = PRIVATE_KEYS["ed25519"].public_key().public_bytes_raw()
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": urlsafe_b64encode(public).decode()}
    for document in (
        jwk,
        {"keys": [jwk]},
        {"keys": []},
        {"kty": "oct", "k": "AAAA"},
        [jwk],
        {"jwk": jwk},
    ):
        refuse(json.dumps(document).encode())
        refuse(b"\xef\xbb\xbf\n" + json.dumps(document, indent=2).encode())
    refuse(str(jwk).encode())
    refuse(json.dumps(jwk).encode() + b";")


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
        lambda: b"MHYw" + secrets.token_urlsafe(45).encode(),
        lambda: b"\xff\xfe" + secrets.token_bytes(62),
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
        b'["a list", "that holds no key", "kty"]',
        base64.b64encode(b'{"password": "a JSON text which is not a key"}'),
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
        b'{"kty"' + b" " * 400_000,
        b'{"kty"' * 60_000,
        b"\xff\xfe" + b"{\x00" * 200_000,
    ):
        start = time.perf_counter()
        try:
            OctKey.import_key(secret)
        except InvalidKeyError:
            pass
        assert time.perf_counter() - start < 1


def test_key_in_utf16_or_encoded_twice():
    """PowerShell and other tools of Windows write a text in UTF-16."""
    pem = as_pem(spki("p256"), b"PUBLIC KEY")
    jwk = json.dumps(export_jwk(ECKey.import_public_key(pem))).encode()
    for data in (pem, jwk, openssh("p256"), spki("p256")):
        encoded = base64.encodebytes(data)
        refuse(base64.b64encode(encoded))
        refuse(encoded.replace(b"\n", b"\\n"))
        for text in (encoded, data) if data.isascii() else (encoded,):
            for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
                refuse(text.decode().encode(encoding))
                refuse(base64.b64encode(text.decode().encode(encoding)))
    refuse(json.dumps(jwk.decode()).encode())
