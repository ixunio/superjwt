"""What a type checker knows of the results. Mypy and pyright read this file too."""

import importlib.resources
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, assert_type

from superjwt import (
    AKPKey,
    Alg,
    ECKey,
    JOSEHeader,
    JWTBaseModel,
    JWTClaims,
    KeySet,
    OctKey,
    OKPKey,
    RemoteKeySet,
    RSAKey,
    Validation,
    ValidationConfig,
    decode,
    decode_with_key_set,
    encode,
    import_jwk,
)


KEY = OctKey.import_key(b"x" * 32)
KEYS = KeySet([KEY])


class Claims(JWTClaims):
    role: str


class Headers(JOSEHeader):
    tenant: str | None = None


TOKEN = encode(Claims(sub="me", role="admin"), KEY, Alg.HS256)


def test_library_is_typed() -> None:
    assert (importlib.resources.files("superjwt") / "py.typed").is_file()


def test_default_model() -> None:
    claims = decode(TOKEN, KEY, Alg.HS256)
    assert_type(claims, JWTClaims)
    assert_type(claims.sub, str | None)
    assert type(claims) is JWTClaims
    claims = decode(TOKEN, KEY, Alg.HS256, validation=Validation.DEFAULT)
    assert_type(claims, JWTClaims)
    assert_type(decode_with_key_set(TOKEN, KEYS), JWTClaims)
    assert_type(
        RemoteKeySet("https://example.com", [Alg.RS256]).load, Callable[[], KeySet]
    )


def test_own_model() -> None:
    claims = decode(TOKEN, KEY, Alg.HS256, validation=Claims, headers_validation=Headers)
    assert_type(claims, Claims)
    assert_type(claims.role, str)
    assert type(claims) is Claims
    assert_type(decode_with_key_set(TOKEN, KEYS, validation=Claims), Claims)


def test_config() -> None:
    now = datetime.now(UTC)
    config = ValidationConfig(model=Claims, now=now, leeway=0)
    claims = decode(TOKEN, KEY, Alg.HS256, validation=config)
    assert_type(claims, Claims)
    assert type(claims) is Claims
    default = decode(TOKEN, KEY, Alg.HS256, validation=ValidationConfig(leeway=0))
    assert_type(default, JWTClaims)
    assert type(default) is JWTClaims


def test_disabled() -> None:
    claims = decode(TOKEN, KEY, Alg.HS256, validation=Validation.DISABLE)
    assert_type(claims, JWTBaseModel)
    assert type(claims) is JWTBaseModel


def test_wrapper() -> None:
    """A function of an application that hands the options over to decode()."""

    def wrapper(token: str, **options: Any) -> JWTBaseModel:
        claims: JWTBaseModel = decode(token, KEY, Alg.HS256, **options)
        return claims

    assert type(wrapper(TOKEN.decode(), validation=Claims)) is Claims


def test_keys() -> None:
    assert_type(OctKey.generate(), OctKey)
    assert_type(ECKey.generate("P-256"), ECKey)
    assert_type(ECKey.import_key(ECKey.generate("P-256").private_key), ECKey)
    jwk = {"kty": "oct", "k": "A" * 43}
    assert_type(import_jwk(jwk), OctKey | RSAKey | ECKey | OKPKey | AKPKey)
    assert_type(AKPKey.generate(), AKPKey)
