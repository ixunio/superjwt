"""A detached payload travels without protection: nothing is read from it but what the
signature covers."""

import json
from datetime import datetime
from typing import Any

import pytest
from pydantic import AliasChoices, BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel, to_pascal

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
    InvalidPayloadError,
    SignatureVerificationError,
    TokenExpiredError,
)

from . import tokens
from .tokens import DAY, SECRET_KEY, TOMORROW, YESTERDAY, forge


def detach(payload: dict[str, Any] | bytes) -> bytes:
    headers, _, signature = forge(payload).split(b".")
    return headers + b".." + signature


def read(compact: bytes, payload: Any, validation: Any = Validation.DEFAULT) -> Any:
    return tokens.read(compact, validation, with_detached_payload=payload)


# ============================================================================
# What was signed is accepted
# ============================================================================


@pytest.mark.parametrize(
    "text",
    [
        '{"sub":"user123","exp":4102444800}',
        '{ "exp" : 4102444800,\n  "sub" : "user123" }\n',
        '{"name":"Zoé 𒃲","n":[1.50,1e-7,-0.0]}',
        '{"name":"Zo\\u00e9"}',
        "{}",
    ],
)
def test_text_is_verified_as_it_was_received(text: str):
    compact = detach(text.encode())
    assert read(compact, text).to_dict() == json.loads(text)
    assert read(compact, text.encode()).to_dict() == json.loads(text)
    with pytest.raises(SignatureVerificationError):
        read(compact, text + " ")


CLAIMS = {
    "sub": "user123",
    "exp": TOMORROW,
    "name": 'Zoé 𒃲 / "quoted" \\ \u2028',
    "numbers": [0, -1, 1.5, 1e-7, 1e22, 123456789.123, 2**62],
    "nested": {"a": None, "b": [True, False, {}]},
}


@pytest.mark.parametrize("validation", [Validation.DEFAULT, Validation.DISABLE])
@pytest.mark.parametrize("model", [dict, JWTBaseModel, JWTClaims])
def test_every_form_of_the_payload(model: Any, validation: Any):
    claims = model(**CLAIMS)
    compact = encode(
        claims, SECRET_KEY, Alg.HS256, detach_payload=True, validation=validation
    )
    attached = encode(claims, SECRET_KEY, Alg.HS256, validation=validation)
    assert compact.split(b".")[2] == attached.split(b".")[2]
    text = JWTBaseModel(**CLAIMS).to_json()
    for payload in (
        text,
        text.encode(),
        CLAIMS,
        JWTBaseModel(**CLAIMS),
        JWTClaims(**CLAIMS),
    ):
        assert read(compact, payload).to_dict() == CLAIMS
        assert read(compact, payload, Validation.DISABLE).to_dict() == CLAIMS


def test_payload_given_as_a_model_of_the_caller():
    class CustomClaims(JWTClaims):
        user_id: str

    claims = CustomClaims(user_id="a", exp=TOMORROW)  # type: ignore[arg-type]
    compact = encode(claims, SECRET_KEY, Alg.HS256, detach_payload=True)
    # it is only a way to write the payload: the claims are validated as for any token
    assert type(read(compact, claims)) is JWTClaims
    assert type(read(compact, claims, CustomClaims)) is CustomClaims
    assert type(read(compact, claims, JWTBaseModel)) is JWTBaseModel


def test_payload_does_not_bring_its_settings_of_time():
    claims = JWTClaims.model_construct(exp=YESTERDAY)
    claims.set_leeway(7 * DAY)
    with pytest.raises(TokenExpiredError):
        read(detach({"exp": YESTERDAY}), claims)
    read(detach({"exp": YESTERDAY}), claims, ValidationConfig(leeway=7 * DAY))


def test_a_weaker_model_does_not_remove_the_checks():
    compact = detach({"exp": YESTERDAY})
    for payload in ({"exp": YESTERDAY}, JWTBaseModel(exp=YESTERDAY)):  # type: ignore
        for validation in (
            Validation.DEFAULT,
            JWTClaims,
            ValidationConfig(leeway=1),
            ValidationConfig(model=JWTClaims),
        ):
            with pytest.raises(TokenExpiredError):
                read(compact, payload, validation)


# ============================================================================
# Nothing can be added or changed
# ============================================================================


@pytest.mark.parametrize("as_model", [False, True])
@pytest.mark.parametrize(
    "added",
    [
        {"internal__now": YESTERDAY - 60},
        {"internal__leeway": 1e9},
        {"_now": YESTERDAY - 60},
        {"admin": True},
        {"exp": TOMORROW},
        {"iss": "issuer"},
        {"sub": "admin"},
        {"none": None},
    ],
)
def test_nothing_can_be_added(added: dict[str, Any], as_model: bool):
    signed = {"sub": "user123", "exp": YESTERDAY}
    received: Any = {**signed, **added}
    text = json.dumps(received, separators=(",", ":"))
    compact = detach(signed)
    if as_model:
        if "none" in added:
            pytest.skip("never written by a model")
        received = JWTBaseModel(**received)
    for validation in (Validation.DEFAULT, Validation.DISABLE, JWTClaims):
        for payload in (received, text, text.encode()):
            with pytest.raises(SignatureVerificationError):
                read(compact, payload, validation)
    with pytest.raises(TokenExpiredError):
        read(compact, signed)


class AliasClaims(JWTClaims):
    user_id: str = Field("nobody", alias="userId")


class AliasOrNameClaims(JWTClaims):
    model_config = ConfigDict(populate_by_name=True)

    user_id: str = Field("nobody", alias="userId")


class CamelClaims(JWTClaims):
    model_config = ConfigDict(alias_generator=to_camel)

    user_id: str = "nobody"


class ChoicesClaims(JWTClaims):
    user_id: str = Field("nobody", validation_alias=AliasChoices("userId", "user_id"))


class HiddenClaims(JWTClaims):
    userId: str = Field("nobody", exclude=True)  # noqa: N815


class PascalClaims(JWTClaims):
    model_config = ConfigDict(alias_generator=to_pascal)


class Actor(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    user_id: str = Field("nobody", alias="userId")


class NestedClaims(JWTClaims):
    act: AliasOrNameClaims | None = None
    chain: list[Actor] | None = None


@pytest.mark.parametrize("as_model", [False, True])
@pytest.mark.parametrize(
    "model", [AliasClaims, AliasOrNameClaims, CamelClaims, ChoicesClaims, HiddenClaims]
)
def test_a_claim_cannot_be_added_under_another_name(
    model: type[JWTClaims], as_model: bool
):
    """These models read 'userId' but do not write it."""
    signed = {"sub": "user123", "exp": TOMORROW, "user_id": "bob"}
    received: Any = {**signed, "userId": "admin"}
    with pytest.raises(SignatureVerificationError):
        read(detach(signed), JWTBaseModel(**received) if as_model else received, model)


def test_a_nested_claim_cannot_be_added_under_another_name():
    for name, value in (
        ("act", lambda actor: actor),
        ("chain", lambda actor: [actor]),
    ):
        signed = {name: value({"user_id": "bob"})}
        received = {name: value({"user_id": "bob", "userId": "admin"})}
        with pytest.raises(SignatureVerificationError):
            read(detach(signed), received, NestedClaims)
        assert read(detach(signed), signed, NestedClaims).to_dict() == signed


def test_the_expiration_cannot_be_moved():
    signed = {"exp": YESTERDAY}
    with pytest.raises(SignatureVerificationError):
        read(detach(signed), {**signed, "Exp": TOMORROW}, PascalClaims)


def test_claims_read_are_the_signed_ones():
    """A model that hides a value cannot make it look signed."""

    class LoudHidden(JWTClaims):
        role: str = Field("nobody", exclude=True)

    compact = detach({"sub": "user123"})
    claims = read(compact, LoudHidden(sub="user123", role="admin"), LoudHidden)
    assert claims.role == "nobody"


# ============================================================================
# Errors
# ============================================================================


def test_signature_comes_first():
    """No other error says anything about a payload that nobody signed."""
    compact = detach({"sub": "user123"})
    for payload in (
        {"exp": YESTERDAY},
        {"sub": 1},
        b"\xff\xfe",
        "not a JSON",
        "[]",
        '{"a":NaN}',
    ):
        with pytest.raises(SignatureVerificationError):
            read(compact, payload)


def test_signed_payload_which_is_not_claims():
    for payload in (b"\xff\xfe", b"not a JSON", b"[]", b'{"a":NaN}'):
        with pytest.raises(InvalidPayloadError):
            read(detach(payload), payload)
    with pytest.raises(ClaimsValidationError):
        read(detach(b'{"sub":1}'), b'{"sub":1}')


def test_payload_which_cannot_be_written():
    compact = detach(b"{}")
    nested: list[Any] = []
    nested.append(nested)
    for payload in (
        {"exp": datetime.now()},
        {"a": object()},
        {"a": float("nan")},
        {"a": "\ud800"},
        {"a": nested},
        "\ud800",
    ):
        with pytest.raises(InvalidPayloadError, match="cannot be written as JSON"):
            read(compact, payload)
    for wrong_type in (1, [], object()):
        with pytest.raises(TypeError, match="Expected str or bytes"):
            read(compact, wrong_type)


def test_missing_and_unexpected_payload():
    with pytest.raises(InvalidPayloadError, match="give it as detached payload"):
        decode(detach({"sub": "user123"}), SECRET_KEY, Alg.HS256)
    # even when an empty payload was signed
    with pytest.raises(InvalidPayloadError, match="has no payload"):
        decode(detach(b""), SECRET_KEY, Alg.HS256)
    with pytest.raises(InvalidPayloadError, match="has no payload"):
        read(detach(b""), b"")


def test_dict_without_validation_is_still_json():
    for claims in ({"exp": datetime.now()}, {"a": 1e999}, {"a": {1, 2}}):
        with pytest.raises(InvalidPayloadError, match="cannot be written as JSON"):
            encode(claims, SECRET_KEY, Alg.HS256, validation=Validation.DISABLE)
