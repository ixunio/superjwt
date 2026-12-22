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
    OctKey,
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
from superjwt.utils import urlsafe_b64encode


SECRET_KEY = "test-secret-key-32-bytes-long!!!"

NOW = int(datetime.now().timestamp())
YESTERDAY = NOW - 24 * 3600
TOMORROW = NOW + 24 * 3600


def detach(payload: dict[str, Any] | bytes) -> bytes:
    """Sign a payload as another JWT library would do, and leave it out of the token."""
    if isinstance(payload, dict):
        payload = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
    headers = urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}')
    signature = Alg.HS256.get_instance().sign(
        headers + b"." + urlsafe_b64encode(payload), OctKey.import_key(SECRET_KEY)
    )
    return headers + b".." + urlsafe_b64encode(signature)


def read(compact: bytes, payload: Any, validation: Any = Validation.DEFAULT) -> Any:
    return decode(
        compact,
        SECRET_KEY,
        Alg.HS256,
        with_detached_payload=payload,
        validation=validation,
    )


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

    claims = CustomClaims(user_id="a", exp=YESTERDAY + 2 * 24 * 3600)
    compact = encode(claims, SECRET_KEY, Alg.HS256, detach_payload=True)
    # its model is the default one
    assert type(read(compact, claims)) is CustomClaims
    # not another one
    assert type(read(compact, claims, JWTClaims)) is JWTClaims
    config = ValidationConfig(model=JWTClaims)
    assert type(read(compact, claims, config)) is JWTClaims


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
        if added.keys() & {"none", "internal__now"}:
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
    claims = read(compact, LoudHidden(sub="user123", role="admin"))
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
        1,
        [],
    ):
        with pytest.raises(InvalidPayloadError, match="cannot be written as JSON"):
            read(compact, payload)


def test_missing_and_unexpected_payload():
    with pytest.raises(InvalidPayloadError, match="give it as detached payload"):
        decode(detach({"sub": "user123"}), SECRET_KEY, Alg.HS256)
    # even when an empty payload was signed
    with pytest.raises(InvalidPayloadError, match="has no payload"):
        decode(detach(b""), SECRET_KEY, Alg.HS256)
    with pytest.raises(InvalidPayloadError, match="has no payload"):
        read(detach(b""), b"")


def test_dict_without_validation_is_still_json():
    for claims, error in (
        ({"exp": datetime.now()}, TypeError),
        ({"a": 1e999}, ValueError),
    ):
        with pytest.raises(error):
            encode(claims, SECRET_KEY, Alg.HS256, validation=Validation.DISABLE)
