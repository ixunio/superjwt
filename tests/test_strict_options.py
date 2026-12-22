"""An option that is misspelled or out of range is never silently ignored."""

import json
import math
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

import pytest
from pydantic import ValidationError
from superjwt import (
    Alg,
    JWTClaims,
    JWTDatetimeFloat,
    JWTDatetimeInt,
    OctKey,
    ValidationConfig,
    decode,
    encode,
)
from superjwt.exceptions import (
    ClaimsValidationError,
    SuperJWTError,
    TokenExpiredError,
    TokenNotYetValidError,
)
from superjwt.utils import urlsafe_b64encode


UTC = timezone.utc
SECRET_KEY = "test-secret-key-32-bytes-long!!!"
NOW = int(datetime.now(UTC).timestamp())


def forge(payload: str | dict[str, Any]) -> bytes:
    text = payload if isinstance(payload, str) else json.dumps(payload)
    signing_input = b".".join(
        urlsafe_b64encode(part) for part in (b'{"alg":"HS256"}', text.encode())
    )
    signature = Alg.HS256.get_instance().sign(
        signing_input, OctKey.import_key(SECRET_KEY)
    )
    return signing_input + b"." + urlsafe_b64encode(signature)


# ============================================================================
# Options
# ============================================================================


@pytest.mark.parametrize(
    "options",
    [
        {"audience": "api"},
        {"issuer": "me"},
        {"leway": 0},
        {"internal__now": datetime.now(UTC)},
        {"verify_exp": False},
        {"model": "JWTClaims"},
        {"model": dict},
        {"model": JWTClaims()},
        {"now": NOW},
        {"now": "2026-01-01T00:00:00Z"},
        {"leeway": "5"},
        {"leeway": True},
        {"leeway": timedelta(seconds=5)},
        {"allow_future_iat": "no"},
        {"allow_future_iat": 0},
        {"enabled": None},
        {"enabled": 0},
        {"forward_pydantic_model": None},
    ],
)
def test_option_that_cannot_be_understood(options: dict[str, Any]):
    with pytest.raises(TypeError):
        ValidationConfig(**options)


@pytest.mark.parametrize("leeway", [math.inf, -math.inf, math.nan, -1, -0.001])
def test_leeway_out_of_range(leeway: float):
    """With an infinite leeway, no token would ever expire."""
    with pytest.raises(ValueError, match="Leeway must be a non-negative float"):
        ValidationConfig(leeway=leeway)
    claims = JWTClaims()
    with pytest.raises(ValueError, match="Leeway must be a non-negative float"):
        claims.set_leeway(leeway)
    assert claims._get_time_settings().leeway == 5.0


def test_wrong_types_on_claims():
    claims = JWTClaims()
    for leeway in (None, "5", True):
        with pytest.raises(TypeError):
            claims.set_leeway(leeway)  # type: ignore[arg-type]
    for now in (NOW, "now"):
        with pytest.raises(TypeError):
            claims.spoof_time(now)  # type: ignore[arg-type]


def test_ordinary_options():
    for options in (
        {"leeway": 0},
        {"leeway": 0.5},
        {"leeway": 10**9},
        {"leeway": None},
        {"now": None},
        {"now": datetime.now()},
        {"now": datetime.now(UTC)},
        {"allow_future_iat": None},
    ):
        ValidationConfig(**options)


# ============================================================================
# Dates of a token
# ============================================================================


@pytest.mark.parametrize("name", ["exp", "nbf", "iat"])
@pytest.mark.parametrize(
    "value",
    [
        '"2042-01-01T00:00:00Z"',
        '"2042-01-01T00:00:00"',
        '"2042-01-01"',
        '"2272147200"',
        '""',
        "true",
        "false",
        "[2272147200]",
        '{"seconds":2272147200}',
        "1e30",
        "1e999",
        "-1e30",
        "253402300800",  # the year 10000
        "1760000000000",  # milliseconds
    ],
)
def test_date_which_is_not_a_number_of_seconds(name: str, value: str):
    with pytest.raises(ClaimsValidationError):
        decode(forge(f'{{"{name}":{value}}}'), SECRET_KEY, Alg.HS256)


def test_dates_of_every_kind_together():
    """A text without timezone cannot be compared with a date which has one."""
    for claims in (
        {"iat": "2020-01-01T00:00:00", "nbf": 1700000000},
        {"nbf": "2020-01-01T00:00:00", "exp": NOW + 60},
        {"iat": NOW, "nbf": "2020-01-01T00:00:00Z", "exp": "2042-01-01T00:00:00"},
    ):
        with pytest.raises(SuperJWTError):
            decode(forge(claims), SECRET_KEY, Alg.HS256)


def test_far_dates_are_in_seconds():
    """They were read as milliseconds."""
    year_5138 = 99_999_999_999
    with pytest.raises(TokenNotYetValidError):
        decode(forge({"nbf": year_5138}), SECRET_KEY, Alg.HS256)
    claims = decode(forge({"exp": year_5138}), SECRET_KEY, Alg.HS256)
    assert isinstance(claims, JWTClaims)
    assert claims.exp == datetime(5138, 11, 16, 9, 46, 39, tzinfo=UTC)
    assert claims.to_dict() == {"exp": year_5138}
    assert encode({"exp": year_5138}, SECRET_KEY, Alg.HS256) == encode(
        claims, SECRET_KEY, Alg.HS256
    )
    with pytest.raises(ValidationError, match="out of range"):
        JWTClaims(exp=NOW * 1000)  # type: ignore[arg-type]


def test_ordinary_dates():
    class CustomClaims(JWTClaims):
        seen: JWTDatetimeInt | None = None
        measured: JWTDatetimeFloat | None = None

    payload = {
        "iat": NOW - 10.75,
        "nbf": NOW - 5,
        "exp": NOW + 60.0,
        "seen": -1,
        "measured": -1.5,
    }
    claims = decode(forge(payload), SECRET_KEY, Alg.HS256, validation=CustomClaims)
    assert claims.to_dict() == {
        "iat": int(NOW - 10.75),
        "nbf": NOW - 5,
        "exp": NOW + 60,
        "seen": -1,
        "measured": -1.5,
    }
    assert claims.iat == datetime.fromtimestamp(NOW - 11, UTC) + timedelta(
        milliseconds=250
    )
    decode(forge({"exp": None, "sub": "a"}), SECRET_KEY, Alg.HS256)
    for name in ("seen", "measured"):
        with pytest.raises(ClaimsValidationError):
            compact = forge({name: "2020-01-01T00:00:00Z"})
            decode(compact, SECRET_KEY, Alg.HS256, validation=CustomClaims)


def test_dates_given_by_the_caller():
    """The caller can still use every kind of date."""
    exp = datetime(2042, 1, 1, tzinfo=UTC)
    expected = {"exp": 2272147200}
    for value in (exp, 2272147200, 2272147200.5, "2042-01-01T00:00:00Z", "2272147200"):
        assert JWTClaims(exp=value).to_dict() == expected  # type: ignore[arg-type]
        compact = encode({"exp": value}, SECRET_KEY, Alg.HS256)
        assert decode(compact, SECRET_KEY, Alg.HS256).to_dict() == expected
    # Decimal is not a float, but pydantic knows it
    assert JWTClaims(exp=Decimal("2272147200")).to_dict() == expected  # type: ignore


def test_dates_with_and_without_timezone_given_by_the_caller():
    now = datetime.now()
    aware = datetime.now(UTC)
    hour = timedelta(hours=1)
    JWTClaims(iat=now, nbf=aware + hour, exp=now + 2 * hour)
    JWTClaims(iat=aware, nbf=now + hour, exp=aware + 2 * hour)
    with pytest.raises(ValidationError, match="'nbf' claim must be greater"):
        JWTClaims(iat=now, nbf=aware - hour)
    with pytest.raises(ValidationError, match="'nbf' claim must be less"):
        JWTClaims(nbf=now + 2 * hour, exp=aware + hour)
    with pytest.raises(TokenExpiredError):
        JWTClaims(exp=now - hour)
