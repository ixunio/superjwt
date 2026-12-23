"""What the author of a model can choose does not turn a check off without a sign, and does
not lose a claim."""

import json
import pickle
import warnings
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Annotated, Any, Literal
from uuid import UUID

import pytest
from pydantic import (
    AliasChoices,
    AliasPath,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    ValidationError,
    field_serializer,
)
from pydantic.alias_generators import to_camel, to_pascal
from superjwt import (
    Alg,
    JOSEHeader,
    JWTBaseModel,
    JWTClaims,
    JWTDatetimeFloat,
    JWTDatetimeInt,
    Validation,
    ValidationConfig,
    decode,
    encode,
    inspect,
)
from superjwt.exceptions import (
    AlgorithmMismatchError,
    ClaimsValidationError,
    HeadersValidationError,
    InvalidHeadersError,
    InvalidPayloadError,
    TokenExpiredError,
    TokenNotYetValidError,
    UnknownKeyError,
)
from superjwt.validations import get_names_read

from .tokens import DAY, NOW, SECRET_KEY, forge, read


# ============================================================================
# Names
# ============================================================================


class Tenant(JWTClaims):
    tenant: str | None = Field(None, alias="tid")


class RequiredTenant(JWTClaims):
    tenant: str = Field(alias="https://example.com/tenant")


class GeneratedTenant(JWTClaims):
    model_config = ConfigDict(alias_generator=to_camel)

    tenant: str
    tenant_region: str = "eu"


class TenantOrName(JWTClaims):
    model_config = ConfigDict(populate_by_name=True)

    tenant: str = Field(alias="tid")


class TenantWithChoices(JWTClaims):
    tenant: str = Field(
        validation_alias=AliasChoices(AliasPath("org", "id"), "tid", "tenant"),
        serialization_alias="tenant",
    )


class Organization(JWTBaseModel):
    region: str = Field("eu", alias="org-region")


class NestedTenant(JWTClaims):
    tenant: str = Field(alias="tid")
    org: Organization = Field(alias="organization")


@pytest.mark.parametrize(
    ("model", "payload"),
    [
        (Tenant, {"tid": "acme"}),
        (RequiredTenant, {"https://example.com/tenant": "acme"}),
        (GeneratedTenant, {"tenant": "acme", "tenantRegion": "us"}),
        (TenantOrName, {"tid": "acme"}),
        (TenantWithChoices, {"tenant": "acme"}),
        (NestedTenant, {"tid": "acme", "organization": {"org-region": "us"}}),
    ],
)
def test_claims_keep_their_names(model: type[JWTClaims], payload: dict[str, Any]):
    """A token that was read, then signed again for longer, lost the claim."""
    payload = {"sub": "me", "iat": NOW, "exp": NOW + 60, **payload}
    claims = read(forge(payload), model)
    assert claims.tenant == "acme"
    claims.revalidate()
    renewed = encode(claims.with_expiration(days=1), SECRET_KEY, Alg.HS256)
    assert inspect(renewed).payload.keys() == payload.keys()
    assert read(renewed, model).tenant == "acme"
    assert read(renewed, model).to_dict()["tenant"] == "acme"

    # a dict is written with the same names, and so is a model without validation
    for claims_to_write, validation in (
        (payload, model),
        (claims, model),
        (claims, ValidationConfig(model=model)),
        (claims, Validation.DISABLE),
    ):
        token = encode(claims_to_write, SECRET_KEY, Alg.HS256, validation=validation)
        assert inspect(token).payload == payload
        assert json.loads(claims.to_json()) == payload

    # the text to send next to a token that has no payload
    detached = encode(claims, SECRET_KEY, Alg.HS256, detach_payload=True)
    for received in (claims, claims.to_json()):
        decoded = decode(
            detached,
            SECRET_KEY,
            Alg.HS256,
            validation=model,
            with_detached_payload=received,
        )
        assert decoded == read(forge(payload), model)


def test_revalidate_still_finds_the_faults():
    for claims in (
        RequiredTenant.model_construct(sub="me"),
        RequiredTenant.model_construct(tenant=1),
        Tenant.model_construct(tenant="acme", exp=NOW - DAY),
    ):
        with pytest.raises((ValidationError, TokenExpiredError)):
            claims.revalidate()


def test_name_that_is_only_for_writing():
    class Issued(JWTClaims):
        tenant: str = Field(serialization_alias="tid")
        limit: int = Field(1, validation_alias="max", serialization_alias="lim")

    token = encode(Issued(tenant="acme", max=2), SECRET_KEY, Alg.HS256)  # type: ignore
    assert inspect(token).payload == {"tid": "acme", "lim": 2}


def test_headers_keep_their_names():
    class Header(JOSEHeader):
        thumbprint: str | None = Field(None, alias="x5t#S256")
        region: str | None = Field(None, alias="https://example.com/region")

    header = Header.model_validate(
        {
            "alg": "HS256",
            "x5t#S256": "abc",
            "https://example.com/region": "eu",
            "crit": ["https://example.com/region"],
        }
    )
    token = encode({}, SECRET_KEY, Alg.HS256, headers=header)
    headers = inspect(token).headers
    assert headers["x5t#S256"] == "abc"
    assert headers["https://example.com/region"] == "eu"
    assert "thumbprint" not in headers
    read(token, headers_validation=Header)


# ============================================================================
# A check cannot be lost
# ============================================================================


@pytest.mark.parametrize("generator", [to_pascal, str.upper, lambda name: f"x-{name}"])
def test_alias_generator_does_not_rename_registered_claims(generator: Any):
    class Dotnet(JWTClaims):
        model_config = ConfigDict(alias_generator=generator)

        tenant_id: str

    tenant = {generator("tenant_id"): "acme"}
    claims = read(forge({**tenant, "sub": "me", "exp": NOW + DAY}), Dotnet)
    assert (claims.tenant_id, claims.sub) == ("acme", "me")
    assert claims.exp is not None
    with pytest.raises(TokenExpiredError):
        read(forge({**tenant, "exp": NOW - DAY}), Dotnet)
    with pytest.raises(TokenNotYetValidError):
        read(forge({**tenant, "nbf": NOW + DAY}), Dotnet)
    with pytest.raises(ClaimsValidationError, match="'iat'"):
        read(forge({**tenant, "iat": NOW + DAY}), Dotnet)


def test_alias_generator_does_not_rename_registered_headers():
    class Header(JOSEHeader):
        model_config = ConfigDict(alias_generator=to_pascal)

    read(forge({}, b'{"alg":"HS256","kid":"a"}'), headers_validation=Header)
    with pytest.raises(HeadersValidationError, match="crit"):
        read(
            forge({}, b'{"alg":"HS256","crit":["exp"],"exp":1}'),
            headers_validation=Header,
        )


class RenamedByGenerator(JWTClaims):
    model_config = ConfigDict(alias_generator=to_pascal)

    exp: JWTDatetimeInt | None = None


class Renamed(JWTClaims):
    nbf: JWTDatetimeInt | None = Field(None, alias="not_before")


class RenamedForReading(JWTClaims):
    iat: JWTDatetimeInt | None = Field(None, validation_alias=AliasChoices("i", "Iat"))


class FoundInside(JWTClaims):
    exp: JWTDatetimeInt | None = Field(None, validation_alias=AliasPath("times", "exp"))


class LateModel(JWTClaims):
    """Not complete before its first use, so its aliases are not known at first."""

    model_config = ConfigDict(alias_generator=to_pascal)

    exp: JWTDatetimeInt | None = None
    actor: "DefinedLater | None" = None


class DefinedLater(BaseModel):
    name: str


@pytest.mark.parametrize(
    ("model", "claim"),
    [
        (RenamedByGenerator, "exp"),
        (Renamed, "nbf"),
        (RenamedForReading, "iat"),
        (FoundInside, "exp"),
        (LateModel, "exp"),
    ],
)
def test_model_that_renames_a_checked_claim(model: type[JWTClaims], claim: str):
    """The claim of the token was among the unknown ones, so an expired token was accepted."""
    for validation in (model, ValidationConfig(model=model)):
        for _ in range(2):
            with pytest.raises(TypeError, match=f"does not read '{claim}'"):
                read(forge({"sub": "me"}), validation)


def test_model_that_reads_a_checked_claim_under_two_names():
    class TwoNames(JWTClaims):
        exp: JWTDatetimeInt = Field(validation_alias=AliasChoices("expires", "exp"))
        nbf: JWTDatetimeInt | None = Field(None, alias="nbf")

    class ByName(RenamedByGenerator):
        model_config = ConfigDict(populate_by_name=True)

    for model in (TwoNames, ByName):
        assert read(forge({"exp": NOW + DAY}), model).exp is not None
        with pytest.raises(TokenExpiredError):
            read(forge({"exp": NOW - DAY}), model)


def test_headers_model_that_renames_a_checked_header():
    class Header(JOSEHeader):
        crit: list[str] | None = Field(None, alias="critical")

    with pytest.raises(TypeError, match="does not read 'crit'"):
        read(forge({}), headers_validation=Header)


class UncheckedExpiration(JWTBaseModel):
    sub: str
    exp: JWTDatetimeInt


class UncheckedStart(JWTBaseModel):
    starts_at: int = Field(0, alias="nbf")


@pytest.mark.parametrize(
    ("model", "claim"), [(UncheckedExpiration, "exp"), (UncheckedStart, "nbf")]
)
def test_model_that_has_a_date_without_checking_it(model: type[JWTBaseModel], claim: str):
    token = forge({"sub": "me", "exp": NOW - DAY, "nbf": NOW + DAY})
    for validation in (model, ValidationConfig(model=model, leeway=0)):
        with pytest.raises(TypeError, match=f"has '{claim}' but does not check it"):
            read(token, validation)


def test_model_without_dates_does_not_need_the_checks():
    class Event(JWTBaseModel):
        event: str

    assert read(forge({"event": "push"}), Event).event == "push"


# ============================================================================
# Dates
# ============================================================================


def test_nbf_before_iat_is_accepted_in_a_token():
    """RFC 7519 has no rule about it, and it helps the readers whose clock is late."""
    token = forge({"iat": NOW, "nbf": NOW - 300, "exp": NOW + DAY})
    claims = read(token)
    assert claims.nbf < claims.iat
    # but it is a mistake in a token that is being made
    with pytest.raises(ClaimsValidationError, match="'nbf' claim must be greater"):
        encode(claims, SECRET_KEY, Alg.HS256)


def test_iat_and_nbf_in_the_same_second():
    class Precise(JWTClaims):
        iat: JWTDatetimeFloat | None = None

    now = datetime.now(UTC).replace(microsecond=500_000) - timedelta(seconds=2)
    for claims in ({"iat": now, "nbf": now}, Precise(iat=now, nbf=now)):
        token = encode(claims, SECRET_KEY, Alg.HS256, validation=Precise)
        assert inspect(token).payload["iat"] > inspect(token).payload["nbf"]
        read(token, Precise)
        encode(read(token, Precise), SECRET_KEY, Alg.HS256)


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
@pytest.mark.parametrize(
    ("annotation", "values"),
    [
        (int, [b"1" + b"0" * 400]),
        (float, [b"1e999", b'"nan"', b'"inf"']),
        (Any, [b"[1]", b'{"a":1}', b"true", b'"tomorrow"', b"1" + b"0" * 400]),
        (int | float | str | bool, [b"true", b'"nan"', b'"9999999999"']),
    ],
    ids=["int", "float", "any", "union"],
)
def test_date_of_another_type(claim: str, annotation: Any, values: list[bytes]):
    model: Any = type(
        "Claims", (JWTClaims,), {"__annotations__": {claim: annotation}, claim: None}
    )
    for value in values:
        with pytest.raises(InvalidPayloadError):
            read(forge(b'{"%s":%s}' % (claim.encode(), value)), model)
    past = {"exp": NOW + DAY}.get(claim, NOW - DAY)
    assert getattr(read(forge({claim: past}), model), claim) == past
    with pytest.raises(ClaimsValidationError):
        read(forge({claim: 2 * NOW - past}), model)


def test_header_of_another_type():
    class Header(JOSEHeader):
        alg: Any
        crit: Any = None

    for alg in (b"[1]", b"{}", b"1", b"null"):
        with pytest.raises(InvalidHeadersError):
            read(forge({}, b'{"alg":%s}' % alg), headers_validation=Header)
    for crit in (b"1", b'"kid"', b"{}", b"[]", b"[[]]", b"[1]"):
        with pytest.raises(HeadersValidationError):
            read(
                forge({}, b'{"alg":"HS256","crit":%s}' % crit), headers_validation=Header
            )


# ============================================================================
# Numbers that JSON does not have
# ============================================================================


@pytest.mark.parametrize("number", [float("inf"), float("-inf"), float("nan")])
@pytest.mark.parametrize("validation", [Validation.DEFAULT, Validation.DISABLE])
def test_numbers_that_json_does_not_have(number: float, validation: Any):
    """pydantic wrote null, so the token said that there is no limit."""
    for claims in (
        {"limit": number},
        {"limits": [1, {"a": (number,)}]},
        JWTClaims.model_construct(limit=number),
    ):
        with pytest.raises(InvalidPayloadError):
            encode(claims, SECRET_KEY, Alg.HS256, validation=validation)
    for headers_validation in (Validation.DEFAULT, Validation.DISABLE):
        with pytest.raises(InvalidHeadersError):
            encode(
                {},
                SECRET_KEY,
                Alg.HS256,
                headers={"alg": "HS256", "limit": number},
                headers_validation=headers_validation,
            )


def test_null_is_still_written():
    for claims in ({"a": [None, 1.5]}, {"a": [{"b": [None]}]}, {"a": "null"}):
        token = encode(claims, SECRET_KEY, Alg.HS256)
        assert inspect(token).payload == claims


def test_number_that_is_too_large_in_a_token():
    for payload in (b'{"a":1e999}', b'{"a":[-1e999]}'):
        with pytest.raises(InvalidPayloadError):
            read(forge(payload))
    assert read(forge(b'{"a":1e300}')).a == 1e300


# ============================================================================
# Errors
# ============================================================================


def test_text_of_the_error_is_short():
    many = b",".join([b"1"] * 6000)
    for headers in (
        b'{"alg":"HS256","crit":[%s]}' % many,
        b'{"alg":"%s"}' % (b"A" * 12_000),
        b'{"alg":"HS256","crit":["%s"]}' % (b"A" * 12_000),
    ):
        with pytest.raises(InvalidHeadersError) as caught:
            read(forge({}, headers))
        assert len(str(caught.value)) < 2000
    with pytest.raises(HeadersValidationError, match="and 5990 other errors") as caught:
        read(forge({}, b'{"alg":"HS256","crit":[%s]}' % many))
    assert len(caught.value.validation_errors) == 6000


class Cat(BaseModel):
    kind: Literal["cat"]


class Dog(BaseModel):
    kind: Literal["dog"]


class Owner(JWTClaims):
    pet: Annotated[Cat | Dog, Field(discriminator="kind")]


class Homepage(JWTClaims):
    page: HttpUrl


def test_errors_and_warnings_do_not_show_the_value():
    secret = "alice@example.com"
    for payload, model in (
        ({"pet": {"kind": secret}}, Owner),
        ({"page": secret}, Homepage),
    ):
        with pytest.raises(ClaimsValidationError) as caught:
            read(forge(payload), model)
        assert "alice" not in str(caught.value)

    claims = JWTClaims(sub="me")
    claims.sub = [secret]  # type: ignore[assignment]
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        with pytest.raises(ClaimsValidationError) as caught:
            encode(claims, SECRET_KEY, Alg.HS256)
        claims.to_dict()
    assert "alice" not in str(caught.value)


def test_headers_without_algorithm_are_refused_without_validation():
    for headers in ({"kid": "a"}, {"alg": None}, {"alg": "HS512"}):
        with pytest.raises(AlgorithmMismatchError):
            encode(
                {},
                SECRET_KEY,
                Alg.HS256,
                headers=headers,
                headers_validation=Validation.DISABLE,
            )


def test_text_that_utf8_cannot_write():
    for validation in (Validation.DEFAULT, Validation.DISABLE):
        with pytest.raises(InvalidPayloadError):
            encode({"a": "\ud800"}, SECRET_KEY, Alg.HS256, validation=validation)


def test_unknown_key_error_can_be_copied():
    for kid in ("a", None):
        error = UnknownKeyError(kid)
        copied = pickle.loads(pickle.dumps(error))
        assert (copied.kid, str(copied)) == (kid, str(error))


def test_model_with_its_own_post_init():
    class Counted(JWTClaims):
        def model_post_init(self, context: Any) -> None:
            pass

    claims = Counted(sub="me")
    claims.set_leeway(1)
    claims.spoof_time(None)
    claims = claims.with_expiration(minutes=1)
    claims.revalidate()
    assert read(encode(claims, SECRET_KEY, Alg.HS256), Counted).now


class Role(str, Enum):
    ADMIN = "admin"


class RichHeader(JOSEHeader):
    tenant: UUID
    role: Role
    issued: datetime


def test_headers_with_types_that_json_does_not_have():
    """They raised a TypeError, while the same fields are written in claims."""
    values = {"tenant": UUID(int=5), "role": Role.ADMIN, "issued": datetime(2026, 1, 2)}
    written = {
        "alg": "HS256",
        "typ": "JWT",
        "tenant": "00000000-0000-0000-0000-000000000005",
        "role": "admin",
        "issued": "2026-01-02T00:00:00",
    }
    given = {"alg": "HS256", **values}
    for headers, validation in (
        (RichHeader(**given), Validation.DEFAULT),
        (RichHeader(**given), Validation.DISABLE),
        (given, RichHeader),
    ):
        token = encode(
            {}, SECRET_KEY, "HS256", headers=headers, headers_validation=validation
        )
        assert inspect(token).headers == written
        read(token, headers_validation=RichHeader)
    with pytest.raises(InvalidHeadersError, match="cannot be written as JSON"):
        encode(
            {},
            SECRET_KEY,
            "HS256",
            headers=given,
            headers_validation=Validation.DISABLE,
        )


def test_algorithm_is_checked_as_it_is_written():
    class OtherAlgorithm(JOSEHeader):
        @field_serializer("alg")
        def write_alg(self, value: str) -> str:
            return "HS512"

    with pytest.raises(AlgorithmMismatchError):
        encode({}, SECRET_KEY, "HS256", headers=OtherAlgorithm(alg="HS256"))


def test_model_that_does_not_read_its_aliases():
    class ByNameOnly(JWTClaims):
        model_config = ConfigDict(validate_by_alias=False, validate_by_name=True)

        tenant: str = Field(alias="tid")

    claims = ByNameOnly(tenant="acme")
    claims.revalidate()
    token = encode(claims, SECRET_KEY, "HS256")
    assert inspect(token).payload == {"tid": "acme"}
    assert get_names_read("tenant", ByNameOnly) == ["tenant"]
