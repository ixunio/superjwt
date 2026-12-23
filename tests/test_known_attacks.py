"""The faults that were published for other JWT libraries, tried on this one."""

import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import serialization

from superjwt import (
    Alg,
    ECKey,
    OctKey,
    RSAKey,
    Validation,
    ValidationConfig,
    decode,
    encode,
)
from superjwt.exceptions import SuperJWTError
from superjwt.key_formats import is_pem_format
from superjwt.utils import urlsafe_b64encode

from .tokens import SECRET_KEY, forge


RSA = RSAKey.generate(2048)
EC = ECKey.generate("P-256")
PEM = RSA.public_key


def public(encoding: str, layout: str) -> bytes:
    key = serialization.load_pem_public_key(PEM)
    return key.public_bytes(
        getattr(serialization.Encoding, encoding),
        getattr(serialization.PublicFormat, layout),
    )


def as_jwk(key: RSAKey) -> dict[str, str]:
    numbers = key._get_public_key_obj().public_numbers()
    modulus = numbers.n.to_bytes(numbers.n.bit_length() // 8, "big")
    return {"kty": "RSA", "e": "AQAB", "n": urlsafe_b64encode(modulus).decode()}


JWK = json.dumps(as_jwk(RSA)).encode()


@pytest.mark.parametrize(
    "public_key",
    [
        pytest.param(PEM, id="PEM: CVE-2015-9235, CVE-2017-11424, CVE-2022-29217"),
        pytest.param(b"\xef\xbb\xbf" + PEM, id="PEM after a byte order mark"),
        pytest.param(b"x" + PEM, id="PEM after another character"),
        pytest.param(public("DER", "SubjectPublicKeyInfo"), id="DER: CVE-2024-33663"),
        pytest.param(public("DER", "PKCS1"), id="PKCS#1 DER"),
        pytest.param(public("OpenSSH", "OpenSSH"), id="OpenSSH"),
        pytest.param(b" " + public("OpenSSH", "OpenSSH"), id="OpenSSH after a space"),
        pytest.param(JWK, id="JWK"),
        pytest.param(b'{"keys":[' + JWK + b"]}", id="JWKS"),
        pytest.param(b"".join(PEM.splitlines()[1:-1]), id="Base64 of a PEM file"),
    ],
)
def test_public_key_used_as_hmac_secret(public_key):
    token = forge({"sub": "admin"}, key=public_key)
    with pytest.raises(SuperJWTError):
        decode(token, public_key, Alg.HS256)
    with pytest.raises(SuperJWTError):
        decode(token, RSA, Alg.RS256)


@pytest.mark.parametrize("name", ["none", "None", "NONE", "nOnE", "", " none"])
def test_token_without_a_signature(name):
    """CVE-2015-2951, CVE-2018-1000531, CVE-2020-15957 and many others."""
    for signature in (b"", b"AA", urlsafe_b64encode(bytes(32))):
        token = b".".join(
            (
                urlsafe_b64encode(json.dumps({"alg": name}).encode()),
                urlsafe_b64encode(b'{"sub":"admin"}'),
                signature,
            )
        )
        for key, alg in ((SECRET_KEY, Alg.HS256), (RSA, Alg.RS256), (EC, Alg.ES256)):
            for headers_validation in (Validation.DEFAULT, Validation.DISABLE):
                with pytest.raises(SuperJWTError):
                    decode(token, key, alg, headers_validation=headers_validation)
    with pytest.raises(SuperJWTError):
        encode({"sub": "admin"}, SECRET_KEY, "none")


def test_ecdsa_signature_made_of_zeros():
    """CVE-2022-21449, "psychic signatures"."""
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    signing_input = encode({"sub": "admin"}, EC, Alg.ES256).rpartition(b".")[0]
    for r, s in ((0, 0), (0, 1), (1, 0), (order, order), (order, 0), (1, order)):
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        token = signing_input + b"." + urlsafe_b64encode(signature)
        with pytest.raises(SuperJWTError):
            decode(token, EC, Alg.ES256)


def test_truncated_signatures():
    """A signature must be complete: a part of it can be guessed."""
    for key, alg in ((SECRET_KEY, Alg.HS256), (RSA, Alg.RS256), (EC, Alg.ES256)):
        head, _, signature = encode({"sub": "me"}, key, alg).rpartition(b".")
        raw = base64.urlsafe_b64decode(signature + b"==")
        for size in (0, 1, 16, len(raw) - 1):
            token = head + b"." + urlsafe_b64encode(raw[:size])
            with pytest.raises(SuperJWTError):
                decode(token, key, alg)
        with pytest.raises(SuperJWTError):
            decode(head + b"." + urlsafe_b64encode(raw + b"\0"), key, alg)


@pytest.mark.parametrize("secret", [b"", "", b"a", b"secret"])
def test_empty_or_short_secret(secret):
    raw = secret.encode() if isinstance(secret, str) else secret
    with pytest.raises(SuperJWTError):
        decode(forge({"sub": "admin"}, key=raw), secret, Alg.HS256)


def test_key_carried_by_the_token():
    """CVE-2018-0114."""
    attacker = RSAKey.generate(2048)
    headers = {"alg": "RS256", "jwk": as_jwk(attacker)}
    token = encode({"sub": "admin"}, attacker, Alg.RS256, headers=headers)
    with pytest.raises(SuperJWTError):
        decode(token, RSA, Alg.RS256)


@pytest.mark.parametrize(
    "headers",
    [
        {"alg": "HS256", "crit": ["x"], "x": 1},
        {"alg": "HS256", "crit": ["b64"], "b64": False},
        {"alg": "HS256", "crit": []},
        {"alg": "HS256", "crit": "x"},
        {"alg": ["HS256"]},
        {"alg": None},
        {"typ": "JWT"},
        b'{"alg":"HS256","alg":"none"}',
        b'{"alg":"none","alg":"HS256"}',
        b"[]",
    ],
    ids=str,
)
def test_headers_that_must_be_refused(headers):
    with pytest.raises(SuperJWTError):
        decode(forge({"sub": "me"}, headers), SECRET_KEY, Alg.HS256)


@pytest.mark.parametrize("payload", [[1], '"text"', 5, None, True, b"", b"{", b"\xff"])
def test_payload_that_is_not_an_object(payload):
    with pytest.raises(SuperJWTError):
        decode(forge(payload), SECRET_KEY, Alg.HS256, validation=Validation.DISABLE)


@pytest.mark.parametrize(
    "value", ["1", "9999999999", True, [9999999999], {}, "2100-01-01"]
)
@pytest.mark.parametrize("name", ["exp", "nbf", "iat"])
def test_date_that_is_not_a_number(name, value):
    with pytest.raises(SuperJWTError):
        decode(forge({name: value}), SECRET_KEY, Alg.HS256)


def test_expired_token_cannot_be_revived():
    expired = {"exp": int(time.time()) - 3600}
    for claims in (
        {},
        {"internal__now": 0},
        {"internal__leeway": 1e9},
        {"_superjwt_time_settings": {"now": 0}},
        {"time_settings": {"leeway": 1e9}},
        {"now": 0, "leeway": 1e9},
    ):
        with pytest.raises(SuperJWTError):
            decode(forge({**expired, **claims}), SECRET_KEY, Alg.HS256)
    for leeway in (float("inf"), float("nan"), -1):
        with pytest.raises(ValueError):
            ValidationConfig(leeway=leeway)


def test_other_spelling_of_a_token():
    """A list of revoked tokens must not be avoided by writing the token in another way."""
    token = forge({"sub": "me"})
    head, _, signature = token.rpartition(b".")
    last = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    others = [token + b"=", token + b"\n", b" " + token, token + b".", token + b"A"]
    others += [head + b"." + signature[:-1] + bytes([c]) for c in last]
    others = [other for other in others if other != token]
    for other in others:
        with pytest.raises(SuperJWTError):
            decode(other, SECRET_KEY, Alg.HS256)


def test_input_made_to_be_slow():
    """The time must grow with the size of the input, not with its square."""
    start = time.process_time()
    assert not is_pem_format(b"-----BEGIN " * 40_000)
    assert is_pem_format(b"-----BEGIN PUBLIC KEY-----\nA" * 20_000)
    for token in (
        "." * 16_000,
        "a" * 16_000,
        urlsafe_b64encode(b'{"a":' + b"[" * 11_000).decode() + ".e30.AAAA",
        forge(b'{"a":' + b"[" * 11_000),
        forge(b'{"exp":' + b"9" * 11_000 + b"}"),
    ):
        with pytest.raises(SuperJWTError):
            decode(token, OctKey.import_key(SECRET_KEY), Alg.HS256)
    assert time.process_time() - start < 5
