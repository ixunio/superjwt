"""An option of ValidationConfig never removes a check that was not mentioned."""

from datetime import UTC, datetime
from typing import Any

import pytest
from superjwt import (
    Alg,
    JWTBaseModel,
    JWTClaims,
    Validation,
    ValidationConfig,
    decode,
    encode,
)
from superjwt.exceptions import (
    ClaimsValidationError,
    TokenExpiredError,
    TokenNotYetValidError,
)
from superjwt.validations import TimeSettings, choose_claims_validation

from .tokens import NOW, SECRET_KEY, forge


HOUR = 3600

OPTIONS = [
    {},
    {"leeway": 0},
    {"leeway": 30.0},
    {"now": datetime.fromtimestamp(NOW, UTC)},
    {"allow_future_iat": True},
    {"allow_future_iat": False},
    {"model": None},
]


@pytest.mark.parametrize("options", OPTIONS)
def test_time_is_checked_without_a_model(options: dict[str, Any]):
    config = ValidationConfig(**options)
    with pytest.raises(TokenExpiredError):
        decode(forge({"exp": NOW - HOUR}), SECRET_KEY, Alg.HS256, validation=config)
    with pytest.raises(TokenNotYetValidError):
        decode(forge({"nbf": NOW + HOUR}), SECRET_KEY, Alg.HS256, validation=config)
    with pytest.raises(ClaimsValidationError):
        decode(forge({"sub": 1}), SECRET_KEY, Alg.HS256, validation=config)
    with pytest.raises(TokenExpiredError):
        encode({"exp": NOW - HOUR}, SECRET_KEY, Alg.HS256, validation=config)

    claims = decode(forge({"exp": NOW + HOUR}), SECRET_KEY, Alg.HS256, validation=config)
    assert type(claims) is JWTClaims


def test_leeway_is_used_without_a_model():
    compact = forge({"exp": NOW - 20})
    decode(compact, SECRET_KEY, Alg.HS256, validation=ValidationConfig(leeway=300))
    for leeway in (None, 0, 5):
        with pytest.raises(TokenExpiredError):
            config = ValidationConfig(leeway=leeway)
            decode(compact, SECRET_KEY, Alg.HS256, validation=config)


def test_time_is_only_ignored_on_request():
    compact = forge({"exp": NOW - HOUR})
    for validation in (
        ValidationConfig(model=JWTBaseModel),
        JWTBaseModel,
        Validation.DISABLE,
    ):
        claims = decode(compact, SECRET_KEY, Alg.HS256, validation=validation)
        assert type(claims) is JWTBaseModel


@pytest.mark.parametrize(
    "validation", [None, False, "disable", "default", {}, JWTClaims(), Validation, dict]
)
def test_validation_that_cannot_be_understood(validation: Any):
    """None disabled every check, while model=None is the default model."""
    for token in (forge({"sub": "me"}), b"not even a token"):
        with pytest.raises(TypeError, match="Validation must be"):
            decode(token, SECRET_KEY, Alg.HS256, validation=validation)
    for claims in ({"sub": "me"}, JWTClaims(sub="me"), None):
        with pytest.raises(TypeError, match="Validation must be"):
            encode(claims, SECRET_KEY, Alg.HS256, validation=validation)


# ============================================================================
# Which model, and which settings
# ============================================================================


class ModelA(JWTClaims):
    field_a: str = "a"


class ModelB(JWTClaims):
    field_b: str = "b"


OWN_NOW = datetime(2024, 1, 1, tzinfo=UTC)
OTHER_NOW = datetime(2025, 1, 1, tzinfo=UTC)


def instance() -> ModelA:
    claims = ModelA()
    claims.set_leeway(20)
    claims.allow_future_iat()
    claims.spoof_time(OWN_NOW)
    return claims


@pytest.mark.parametrize(
    ("validation", "for_a_dict", "for_an_instance"),
    [
        (Validation.DEFAULT, JWTClaims, ModelA),
        (Validation.DISABLE, None, None),
        (ModelB, ModelB, ModelB),
        (JWTClaims, JWTClaims, JWTClaims),
        (ValidationConfig(), JWTClaims, ModelA),
        (ValidationConfig(leeway=1), JWTClaims, ModelA),
        # the model was ignored for an instance
        (ValidationConfig(model=ModelB), ModelB, ModelB),
        (ValidationConfig(model=JWTBaseModel), JWTBaseModel, JWTBaseModel),
    ],
)
def test_model_that_is_used(validation: Any, for_a_dict: Any, for_an_instance: Any):
    assert choose_claims_validation(validation, {"sub": "me"})[0] is for_a_dict
    assert choose_claims_validation(validation)[0] is for_a_dict
    assert choose_claims_validation(validation, instance())[0] is for_an_instance


def test_settings_that_are_used():
    default = TimeSettings(now=None, leeway=5.0, allow_future_iat=False)
    own = TimeSettings(now=OWN_NOW, leeway=20, allow_future_iat=True)
    for validation in (Validation.DEFAULT, ModelB, ValidationConfig(model=ModelB)):
        assert choose_claims_validation(validation, {})[1] == default
        assert choose_claims_validation(validation, instance())[1] == own

    # what is given has priority, even when it is a default value
    config = ValidationConfig(leeway=0, allow_future_iat=False)
    assert choose_claims_validation(config, instance())[1] == TimeSettings(
        now=OWN_NOW, leeway=0, allow_future_iat=False
    )
    config = ValidationConfig(now=OTHER_NOW)
    assert choose_claims_validation(config, instance())[1] == TimeSettings(
        now=OTHER_NOW, leeway=20, allow_future_iat=True
    )
    assert choose_claims_validation(config, {})[1] == TimeSettings(now=OTHER_NOW)


def test_model_of_a_config_is_used_for_an_instance():
    class NeedsRole(JWTClaims):
        role: str

    claims = JWTClaims(sub="me")
    for validation in (NeedsRole, ValidationConfig(model=NeedsRole)):
        with pytest.raises(ClaimsValidationError, match="role"):
            encode(claims, SECRET_KEY, Alg.HS256, validation=validation)
