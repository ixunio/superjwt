"""An option that is misspelled or out of range is never silently ignored."""

import math
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
from pydantic import ValidationError, field_validator

from superjwt import (
    Alg,
    JWTClaims,
    JWTDatetimeFloat,
    JWTDatetimeInt,
    ValidationConfig,
    decode,
    encode,
    set_max_token_bytes,
)
from superjwt.exceptions import (
    ClaimsValidationError,
    SuperJWTError,
    TokenExpiredError,
    TokenNotYetValidError,
)
from superjwt.jws import get_max_token_bytes

from .tokens import NOW, SECRET_KEY, forge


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
        {"enabled": True},
    ],
)
def test_option_that_cannot_be_understood(options: dict[str, Any]):
    with pytest.raises(TypeError):
        ValidationConfig(**options)


@pytest.mark.parametrize("leeway", [math.inf, -math.inf, math.nan, -1, -0.001])
def test_leeway_out_of_range(leeway: float):
    """With an infinite leeway, no token would ever expire."""
    with pytest.raises(ValueError, match="Leeway must be a finite number"):
        ValidationConfig(leeway=leeway)
    claims = JWTClaims()
    with pytest.raises(ValueError, match="Leeway must be a finite number"):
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
    for name in ("iat", "nbf", "exp"):
        with pytest.raises(
            ClaimsValidationError, match=f"'{name}' claim must not be null"
        ):
            decode(forge({name: None, "sub": "a"}), SECRET_KEY, Alg.HS256)
    for name in ("seen", "measured"):
        with pytest.raises(ClaimsValidationError):
            compact = forge({name: "2020-01-01T00:00:00Z"})
            decode(compact, SECRET_KEY, Alg.HS256, validation=CustomClaims)


def test_model_that_reads_a_date_in_its_own_way():
    """Such as the one of an issuer that writes 0 for a token that never expires."""

    class ZeroIsNever(JWTClaims):
        @field_validator("exp", mode="before")
        @classmethod
        def read_zero(cls, value: Any) -> Any:
            return None if value == 0 else value

    compact = forge({"exp": 0})
    assert decode(compact, SECRET_KEY, Alg.HS256, validation=ZeroIsNever).exp is None
    with pytest.raises(TokenExpiredError):
        decode(compact, SECRET_KEY, Alg.HS256)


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


# ============================================================================
# Other settings
# ============================================================================


@pytest.mark.parametrize(
    ("max_bytes", "error"),
    [
        (0, ValueError),
        (-1, ValueError),
        (None, TypeError),
        ("16384", TypeError),
        (True, TypeError),
        (math.inf, TypeError),
    ],
)
def test_token_size_which_is_not_a_limit(max_bytes: Any, error: type[Exception]):
    before = get_max_token_bytes()
    with pytest.raises(error, match="Maximum size must be a"):
        set_max_token_bytes(max_bytes)
    assert get_max_token_bytes() == before


@pytest.mark.parametrize(
    ("durations", "error"),
    [
        ({}, ValueError),
        ({"minutes": None}, ValueError),
        ({"minutes": 0}, ValueError),
        ({"hours": 1, "days": -1}, ValueError),
        ({"days": math.nan}, ValueError),
        ({"days": math.inf}, ValueError),
        ({"minutes": True}, TypeError),
        ({"minutes": "5"}, TypeError),
        ({"minutes": timedelta(minutes=5)}, TypeError),
    ],
)
def test_expiration_without_a_usable_duration(
    durations: dict[str, Any], error: type[Exception]
):
    """Without any duration, the claims were already expired."""
    with pytest.raises(error, match="Expiration"):
        JWTClaims().with_expiration(**durations)


def test_expiration_adds_the_durations():
    claims = JWTClaims()
    claims.spoof_time(datetime.fromtimestamp(NOW, UTC))
    claims = claims.with_expiration(minutes=1, hours=0.5, days=2)
    assert claims.to_dict() == {"exp": NOW + 60 + 1800 + 2 * 24 * 3600}
