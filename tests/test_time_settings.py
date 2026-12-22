"""The caller alone decides the current time and the leeway: no name in a token leads to
them, however the token or the model is made."""

import copy
import json
import pickle
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Generic, TypeVar

import pytest
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Json,
    field_validator,
    model_validator,
)
from pydantic.alias_generators import to_camel
from superjwt import (
    Alg,
    JOSEHeader,
    JWTClaims,
    OctKey,
    Validation,
    ValidationConfig,
    decode,
    encode,
    inspect,
)
from superjwt.exceptions import (
    ClaimsValidationError,
    TokenExpiredError,
    TokenNotYetValidError,
)
from superjwt.utils import urlsafe_b64encode


UTC = timezone.utc
SECRET_KEY = "test-secret-key-32-bytes-long!!!"

NOW = int(datetime.now(UTC).timestamp())
YESTERDAY = NOW - 24 * 3600
TOMORROW = NOW + 24 * 3600
BEFORE_YESTERDAY = datetime.fromtimestamp(YESTERDAY - 60, UTC)

# Every name which could mean something to the library, now or in version 0.8.0. The values
# would make a token which expired yesterday look valid.
SETTINGS = {"now": YESTERDAY - 60, "leeway": 1e9, "allow_future_iat": True}
NAMES: list[dict[str, Any]] = [
    {f"{prefix}{name}": value}
    for prefix in ("", "_", "__", "internal__", "superjwt_")
    for name, value in SETTINGS.items()
]
for holder in (
    "_superjwt_time_settings",
    "time_settings",
    "_get_time_settings",
    "context",
):
    NAMES.append({holder: SETTINGS})
    NAMES.append({holder: list(SETTINGS.values())})
NAMES += [
    {"_get_now": YESTERDAY - 60},
    {"__pydantic_private__": {"_superjwt_time_settings": SETTINGS}},
    {"__dict__": SETTINGS},
    {"__class__": "JWTBaseModel"},
    {"model_config": {}},
    {"cls": "JWTBaseModel"},
    {"_fields_set": ["exp"]},
    {"operation": "encode"},
]
EVERY_NAME = {name: value for names in NAMES for name, value in names.items()}
every_name = pytest.mark.parametrize("names", NAMES, ids=[next(iter(n)) for n in NAMES])


class CustomClaims(JWTClaims):
    user_id: str = "user123"


class CamelClaims(JWTClaims):
    model_config = ConfigDict(alias_generator=to_camel)

    user_id: str = "user123"


class DelegationClaims(JWTClaims):
    act: JWTClaims | None = None
    chain: list[JWTClaims] | None = None


def forge(payload: dict[str, Any], headers: dict[str, Any] | None = None) -> bytes:
    """Sign a token as another JWT library would do, whatever it contains."""
    signing_input = b".".join(
        urlsafe_b64encode(json.dumps(part, separators=(",", ":")).encode("utf-8"))
        for part in (headers or {"alg": "HS256", "typ": "JWT"}, payload)
    )
    signature = Alg.HS256.get_instance().sign(
        signing_input, OctKey.import_key(SECRET_KEY)
    )
    return signing_input + b"." + urlsafe_b64encode(signature)


def read(compact: bytes, validation: Any = Validation.DEFAULT, **kwargs: Any) -> Any:
    return decode(compact, SECRET_KEY, Alg.HS256, validation=validation, **kwargs)


# ============================================================================
# A token does not choose the time
# ============================================================================


@every_name
@pytest.mark.parametrize(
    "validation",
    [
        pytest.param(Validation.DEFAULT, id="default"),
        pytest.param(CustomClaims, id="custom-model"),
        pytest.param(CamelClaims, id="alias-generator"),
        pytest.param(ValidationConfig(model=CustomClaims, leeway=30), id="config"),
    ],
)
def test_token_cannot_revive_itself(names: dict[str, Any], validation: Any):
    for exp in ("exp", "Exp"):
        payload = {"sub": "user123", "exp": YESTERDAY, exp: YESTERDAY, **names}
        with pytest.raises(TokenExpiredError):
            read(forge(payload), validation)
    # the same as text, and for a detached payload
    detached = {"sub": "user123", "exp": YESTERDAY, **names}
    headers, _, signature = forge(detached).split(b".")
    with pytest.raises(TokenExpiredError):
        read(
            headers + b".." + signature,
            validation,
            with_detached_payload=json.dumps(detached, separators=(",", ":")),
        )


@every_name
def test_token_cannot_move_its_other_dates(names: dict[str, Any]):
    names = {k: TOMORROW + 60 if v == YESTERDAY - 60 else v for k, v in names.items()}
    with pytest.raises(TokenNotYetValidError):
        read(forge({"nbf": TOMORROW, **names}))
    with pytest.raises(ClaimsValidationError, match="must not be in the future"):
        read(forge({"iat": TOMORROW, **names}))


@every_name
def test_token_cannot_revive_the_claims_inside_it(names: dict[str, Any]):
    nested = {"sub": "admin", "exp": YESTERDAY, **names}
    for payload in ({"act": nested}, {"chain": [nested]}):
        with pytest.raises(TokenExpiredError):
            read(forge(payload), DelegationClaims)


@every_name
def test_names_are_ordinary_claims(names: dict[str, Any]):
    """They are kept like any claim that the library does not know."""
    payload = {"sub": "user123", "exp": TOMORROW, **names}
    for validation in (Validation.DEFAULT, CustomClaims, Validation.DISABLE, None):
        claims = read(forge(payload), validation)
        assert claims.to_dict().items() >= payload.items()
        assert claims._get_time_settings() == JWTClaims()._get_time_settings()
        compact = encode(payload, SECRET_KEY, Alg.HS256, validation=validation)
        assert inspect(compact).payload.items() >= payload.items()
    # and not carried to the next token
    renewed = read(forge(payload)).with_expiration(minutes=5)
    assert 290 < renewed.exp.timestamp() - datetime.now(UTC).timestamp() < 301


@pytest.mark.parametrize("make", [lambda c: JWTClaims(**c), JWTClaims.model_validate])
def test_model_made_from_received_data(make: Any):
    received = {k: v for k, v in EVERY_NAME.items() if k != "__dict__"}
    with pytest.raises(TokenExpiredError):
        make({"exp": YESTERDAY, **received})


def test_model_constructed_from_received_data():
    """model_construct() checks nothing, but what comes next still does."""
    received = {k: v for k, v in EVERY_NAME.items() if k not in ("cls", "_fields_set")}
    claims = JWTClaims.model_construct(exp=YESTERDAY, **received)  # type: ignore
    with pytest.raises(TokenExpiredError):
        claims.revalidate()
    with pytest.raises(TokenExpiredError):
        encode(claims, SECRET_KEY, Alg.HS256)


# ============================================================================
# Even when the model makes the names appear
# ============================================================================


class JsonStringClaims(JWTClaims):
    act: Json[JWTClaims] | None = None


class EncodedStringClaims(JWTClaims):
    act: Annotated[JWTClaims, BeforeValidator(lambda v: json.loads(v))] | None = None


T = TypeVar("T")


class GenericClaims(JWTClaims, Generic[T]):
    act: T


@every_name
@pytest.mark.parametrize(
    "model", [JsonStringClaims, EncodedStringClaims, GenericClaims[Json[JWTClaims]]]
)
def test_claims_inside_a_string(names: dict[str, Any], model: type[JWTClaims]):
    nested = json.dumps({"sub": "admin", "exp": YESTERDAY, **names})
    with pytest.raises(TokenExpiredError):
        read(forge({"act": nested}), model)


class LowerKeys(JWTClaims):
    @model_validator(mode="before")
    @classmethod
    def lower_keys(cls, data: Any) -> Any:
        return {key.lower(): value for key, value in data.items()}


class LowerKeysWrap(JWTClaims):
    @model_validator(mode="wrap")
    @classmethod
    def lower_keys(cls, data: Any, handler: Any) -> Any:
        return handler({key.lower(): value for key, value in data.items()})


class LowerKeysMixin(BaseModel):
    @model_validator(mode="before")
    @classmethod
    def lower_keys(cls, data: Any) -> Any:
        return {key.lower(): value for key, value in data.items()}


class LowerKeysFromMixin(JWTClaims, LowerKeysMixin):
    """The validator of the mixin runs after the ones of JWTClaims."""


@every_name
@pytest.mark.parametrize("model", [LowerKeys, LowerKeysWrap, LowerKeysFromMixin])
def test_validator_that_renames_claims(names: dict[str, Any], model: type[JWTClaims]):
    names = {name.upper(): value for name, value in names.items()}
    compact = forge({"EXP": YESTERDAY, **names})
    with pytest.raises(TokenExpiredError):
        read(compact, model)
    # the caller still sets the parameters of the same model
    for options in ({"now": BEFORE_YESTERDAY}, {"leeway": 1e9}):
        claims = read(compact, ValidationConfig(model=model, **options))
        assert claims.to_dict()["exp"] == YESTERDAY


@pytest.mark.filterwarnings("ignore:Field name")
def test_model_with_a_claim_named_now():
    """The claim replaces the 'now' property of the model, not the clock."""

    try:

        class NowClaims(JWTClaims):
            now: datetime | None = None  # type: ignore

    except NameError:
        pytest.skip("this version of pydantic refuses the model")

    payload = {"exp": YESTERDAY, "now": YESTERDAY - 60}
    with pytest.raises(TokenExpiredError):
        read(forge(payload), NowClaims)
    claims = NowClaims(now=BEFORE_YESTERDAY).with_expiration(minutes=5)
    assert claims.exp is not None
    assert claims.exp.timestamp() > NOW


def test_headers_with_claims():
    class ClaimsInHeader(JOSEHeader, JWTClaims):
        """Claims replicated as header parameters (RFC 7519, section 5.3)."""

    for names in NAMES:
        compact = forge({}, {"alg": "HS256", "exp": YESTERDAY, **names})
        with pytest.raises(TokenExpiredError):
            read(compact, headers_validation=ClaimsInHeader)
        read(
            compact, headers_validation=ValidationConfig(model=ClaimsInHeader, leeway=1e9)
        )


# ============================================================================
# The caller does
# ============================================================================


@pytest.mark.parametrize("model", [None, JWTClaims, CustomClaims, CamelClaims])
def test_caller_sets_the_parameters_with_validation_config(model: Any):
    for payload, options in (
        ({"exp": YESTERDAY}, {"now": BEFORE_YESTERDAY}),
        ({"exp": YESTERDAY}, {"leeway": 1e9}),
        ({"iat": TOMORROW}, {"allow_future_iat": True}),
        ({"nbf": TOMORROW}, {"now": datetime.fromtimestamp(TOMORROW + 60, UTC)}),
    ):
        claims = read(forge(payload), ValidationConfig(model=model, **options))
        assert claims.to_dict().items() >= payload.items()
        # the claims keep the settings they were read with
        claims.revalidate()
        with pytest.raises(ClaimsValidationError):
            read(forge(payload), model or JWTClaims)


def test_settings_are_for_the_claims_inside_too():
    compact = forge({"act": {"exp": YESTERDAY}, "chain": [{"exp": YESTERDAY}]})
    for options in ({"now": BEFORE_YESTERDAY}, {"leeway": 1e9}):
        read(compact, ValidationConfig(model=DelegationClaims, **options))

    compact = forge({"act": {"exp": int(datetime.now(UTC).timestamp()) - 1}})
    read(compact, DelegationClaims)
    with pytest.raises(TokenExpiredError):
        read(compact, ValidationConfig(model=DelegationClaims, leeway=0))


def test_validators_of_the_model_see_the_settings():
    seen = []

    class SpyClaims(JWTClaims):
        @model_validator(mode="after")
        def spy(self) -> "SpyClaims":
            seen.append(self.now)
            return self

        @field_validator("*", mode="before")
        @classmethod
        def strip(cls, value: Any) -> Any:
            return value.strip() if isinstance(value, str) else value

    config = ValidationConfig(model=SpyClaims, now=BEFORE_YESTERDAY)
    claims = read(forge({"exp": YESTERDAY, "sub": " a "}), config)
    assert seen == [BEFORE_YESTERDAY]
    assert claims.sub == "a"


def spoofed() -> JWTClaims:
    claims = JWTClaims(sub="user123")
    claims.spoof_time(BEFORE_YESTERDAY)
    claims.set_leeway(0)
    claims.allow_future_iat()
    return claims.with_expiration(minutes=5)


def test_settings_of_an_instance():
    claims = spoofed()
    assert claims.to_dict() == {"sub": "user123", "exp": YESTERDAY - 60 + 300}
    settings = claims._get_time_settings()
    assert (settings.now, settings.leeway, settings.allow_future_iat) == (
        BEFORE_YESTERDAY,
        0,
        True,
    )
    # kept by every kind of copy
    for other in (
        claims.model_copy(),
        claims.model_copy(deep=True),
        copy.copy(claims),
        copy.deepcopy(claims),
        pickle.loads(pickle.dumps(claims)),
        claims.with_issued_at(),
    ):
        assert other._get_time_settings() == settings
        other.revalidate()
        encode(other, SECRET_KEY, Alg.HS256)
        other.spoof_time(None)
        with pytest.raises(TokenExpiredError):
            encode(other, SECRET_KEY, Alg.HS256)
        with pytest.raises(TokenExpiredError):
            other.revalidate()
    # not written, not shown and not shared
    assert claims._get_time_settings() == settings
    assert "settings" not in f"{claims!r} {claims.to_json()} {claims.model_dump()}"
    assert "settings" not in json.dumps(JWTClaims.model_json_schema())
    with pytest.raises(TokenExpiredError):
        JWTClaims(**claims.to_dict())


def test_settings_of_an_instance_given_as_detached_payload():
    claims = spoofed()
    compact = encode(claims, SECRET_KEY, Alg.HS256, detach_payload=True)
    assert read(compact, with_detached_payload=claims).to_dict() == claims.to_dict()
    with pytest.raises(TokenExpiredError):
        read(compact, with_detached_payload=claims.to_dict())
    # the configuration of the call wins
    config = ValidationConfig(now=datetime.now(UTC))
    with pytest.raises(TokenExpiredError):
        read(compact, config, with_detached_payload=claims)


def test_configuration_wins_over_the_instance():
    claims = spoofed()
    with pytest.raises(TokenExpiredError):
        encode(
            claims,
            SECRET_KEY,
            Alg.HS256,
            validation=ValidationConfig(now=datetime.now(UTC)),
        )
    encode(
        claims,
        SECRET_KEY,
        Alg.HS256,
        validation=ValidationConfig(now=BEFORE_YESTERDAY + timedelta(minutes=1)),
    )


class HandoffClaims(JWTClaims):
    action: str


def test_validation_at_another_time():
    """Read the claims as they were at the time of issuance."""
    compact = forge({"iat": YESTERDAY, "exp": YESTERDAY + 60, "action": "push"})
    issued_at = read(compact, Validation.DISABLE).to_dict()["iat"]
    config = ValidationConfig(
        model=HandoffClaims, now=datetime.fromtimestamp(issued_at, UTC)
    )
    assert read(compact, config).action == "push"

    # version 0.8.0 took the time from this name: it is refused, not accepted at any time
    with pytest.raises(TokenExpiredError):
        HandoffClaims.model_validate(
            {**read(compact, Validation.DISABLE).to_dict(), "internal__now": issued_at}
        )
