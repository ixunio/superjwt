"""An option of ValidationConfig never removes a check that was not mentioned."""

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from superjwt import (
    Alg,
    JOSEHeader,
    JWTBaseModel,
    JWTClaims,
    Validation,
    ValidationConfig,
    decode,
    encode,
)
from superjwt.exceptions import (
    ClaimsValidationError,
    HeadersValidationError,
    TokenExpiredError,
    TokenNotYetValidError,
)


SECRET_KEY = "test-secret-key-32-bytes-long!!!"
NOW = datetime.now(timezone.utc)
HOUR = timedelta(hours=1)

OPTIONS = [
    {},
    {"leeway": 0},
    {"leeway": 30.0},
    {"now": NOW},
    {"allow_future_iat": True},
    {"allow_future_iat": False},
    {"forward_pydantic_model": False},
    {"model": None},
]


def sign(**claims: Any) -> bytes:
    claims = {
        name: int(value.timestamp()) if isinstance(value, datetime) else value
        for name, value in claims.items()
    }
    return encode(claims, SECRET_KEY, Alg.HS256, validation=Validation.DISABLE)


@pytest.mark.parametrize("options", OPTIONS)
def test_time_is_checked_without_a_model(options: dict[str, Any]):
    config = ValidationConfig(**options)
    with pytest.raises(TokenExpiredError):
        decode(sign(exp=NOW - HOUR), SECRET_KEY, Alg.HS256, validation=config)
    with pytest.raises(TokenNotYetValidError):
        decode(sign(nbf=NOW + HOUR), SECRET_KEY, Alg.HS256, validation=config)
    with pytest.raises(ClaimsValidationError):
        decode(sign(sub=1), SECRET_KEY, Alg.HS256, validation=config)
    with pytest.raises(TokenExpiredError):
        encode({"exp": NOW - HOUR}, SECRET_KEY, Alg.HS256, validation=config)

    claims = decode(sign(exp=NOW + HOUR), SECRET_KEY, Alg.HS256, validation=config)
    assert type(claims) is JWTClaims


def test_leeway_is_used_without_a_model():
    compact = sign(exp=NOW - timedelta(seconds=20))
    decode(compact, SECRET_KEY, Alg.HS256, validation=ValidationConfig(leeway=300))
    for leeway in (None, 0, 5):
        with pytest.raises(TokenExpiredError):
            config = ValidationConfig(leeway=leeway)
            decode(compact, SECRET_KEY, Alg.HS256, validation=config)


def test_headers_are_checked_without_a_model():
    for headers in ({"alg": "HS256", "kid": 1}, {"alg": "HS256", "crit": ["x"]}):
        compact = encode(
            {}, SECRET_KEY, Alg.HS256, headers=headers, headers_validation=None
        )
        with pytest.raises(HeadersValidationError):
            decode(compact, SECRET_KEY, Alg.HS256, headers_validation=ValidationConfig())
        with pytest.raises(HeadersValidationError):
            encode(
                {},
                SECRET_KEY,
                Alg.HS256,
                headers=headers,
                headers_validation=ValidationConfig(),
            )
    config = ValidationConfig(model=JOSEHeader)
    decode(sign(), SECRET_KEY, Alg.HS256, headers_validation=config)


def test_time_is_only_ignored_on_request():
    compact = sign(exp=NOW - HOUR)
    for validation in (
        ValidationConfig(model=JWTBaseModel),
        ValidationConfig(enabled=False),
        JWTBaseModel,
        Validation.DISABLE,
        None,
    ):
        claims = decode(compact, SECRET_KEY, Alg.HS256, validation=validation)
        assert type(claims) is JWTBaseModel
