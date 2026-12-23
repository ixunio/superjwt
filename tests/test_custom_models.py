"""Whatever the author of a model chooses, no check is turned off without an error, and no
claim is lost."""

import json
import math
import pickle
import warnings
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Annotated, Any, ClassVar, Literal, NewType, TypeVar
from uuid import UUID

import pytest
from pydantic import (
    AliasChoices,
    AliasPath,
    AwareDatetime,
    Base64Bytes,
    BaseModel,
    ConfigDict,
    Field,
    FutureDatetime,
    HttpUrl,
    PastDatetime,
    ValidationError,
    computed_field,
    create_model,
    field_serializer,
    field_validator,
    model_serializer,
    model_validator,
)
from pydantic.alias_generators import to_camel, to_pascal
from typing_extensions import TypeAliasType  # a dependency of pydantic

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
from superjwt.models import get_paths_read
from superjwt.utils import urlsafe_b64decode

from .tokens import DAY, NOW, SECRET_KEY, forge, read


T = TypeVar("T", bound=datetime)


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
        with pytest.raises((ValueError, TokenExpiredError)):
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


class FirstOfTwoNames(JWTClaims):
    """The other name wins: an expired token would add it to be accepted for longer."""

    exp: JWTDatetimeInt = Field(validation_alias=AliasChoices("expires", "exp"))


class InsideFirst(JWTClaims):
    """The same, with a value that is inside another claim."""

    exp: JWTDatetimeInt = Field(
        validation_alias=AliasChoices(AliasPath("expires", "at"), "exp")
    )


class NotWritten(JWTClaims):
    exp: JWTDatetimeInt | None = Field(None, exclude=True)


class ByNameToo(RenamedByGenerator):
    model_config = ConfigDict(populate_by_name=True)


class RenamedForWriting(JWTClaims):
    """The readers of the token would not find when it expires."""

    exp: JWTDatetimeInt | None = Field(None, serialization_alias="expires")


class ByNameOnly(JWTClaims):
    model_config = ConfigDict(validate_by_alias=False, validate_by_name=True)

    nbf: JWTDatetimeInt | None = Field(None, alias="not_before")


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
        (FirstOfTwoNames, "exp"),
        (InsideFirst, "exp"),
        (NotWritten, "exp"),
        (ByNameToo, "exp"),
        (RenamedForWriting, "exp"),
        (ByNameOnly, "nbf"),
        (LateModel, "exp"),
    ],
)
def test_model_that_renames_a_checked_claim(model: type[JWTClaims], claim: str):
    """The claim of the token would be among the unknown ones, so an expired token would be
    accepted."""
    message = f"does not read and write '{claim}'"
    claims = {"sub": "me", "expires": NOW + DAY, "Exp": NOW + DAY, "exp": NOW + DAY}
    for validation in (model, ValidationConfig(model=model)):
        for _ in range(2):  # the answer is kept for the next time
            with pytest.raises(TypeError, match=message):
                read(forge(claims), validation)
            with pytest.raises(TypeError, match=message):
                encode(claims, SECRET_KEY, "HS256", validation=validation)
    with pytest.raises(TypeError, match=message):
        model(**claims)


def test_second_name_for_reading():
    """The registered name wins, and the other one is only read without it."""

    class SecondName(JWTClaims):
        exp: JWTDatetimeInt = Field(
            validation_alias=AliasChoices("exp", "expires"), serialization_alias="exp"
        )

    for claims in ({"exp": NOW - DAY, "expires": NOW + DAY}, {"expires": NOW - DAY}):
        with pytest.raises(TokenExpiredError):
            read(forge(claims), SecondName)
    claims = read(forge({"expires": NOW + DAY}), SecondName)
    assert inspect(encode(claims, SECRET_KEY, "HS256")).payload == {"exp": NOW + DAY}


def test_checked_claim_that_is_not_a_field_any_more():
    class Constant(JWTClaims):
        exp: ClassVar[Any] = None  # type: ignore[misc]

    with pytest.raises(TypeError, match="does not read and write 'exp'"):
        read(forge({"exp": NOW - DAY}), Constant)


def test_model_inside_another_one_is_checked_too():
    class Outside(JWTClaims):
        inside: JWTClaims

    class RenamesInside(JWTClaims):
        inside: Renamed

    class ForgetsInside(JWTClaims):
        inside: list[UncheckedExpiration]

    past = {"sub": "me", "exp": NOW - DAY}
    with pytest.raises(TokenExpiredError):
        read(forge({"inside": past}), Outside)
    with pytest.raises(TypeError, match="Renamed does not read and write 'nbf'"):
        read(forge({"inside": {}}), RenamesInside)
    with pytest.raises(TypeError, match="UncheckedExpiration has 'exp'"):
        read(forge({"inside": [past]}), ForgetsInside)


def test_model_with_its_own_init():
    """pydantic calls it without the context, so the settings of the caller would be lost."""

    class OwnInit(JWTClaims):
        def __init__(self, **claims: Any):
            super().__init__(**claims)

    for use in (
        lambda: OwnInit(sub="me"),
        lambda: read(forge({"sub": "me"}), OwnInit),
        lambda: encode({"sub": "me"}, SECRET_KEY, "HS256", validation=OwnInit),
    ):
        with pytest.raises(TypeError, match="OwnInit has its own __init__"):
            use()


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
@pytest.mark.parametrize(
    "annotation",
    [
        datetime,
        datetime | None,
        AwareDatetime,
        Annotated[datetime, Field(description="A date")] | None,
        Annotated[datetime | None, Field(description="A date")],
        PastDatetime | FutureDatetime,
        NewType("Date", datetime),
        TypeAliasType("Date", datetime | None),
        TypeAliasType("Optional", T | None, type_params=(T,))[datetime],  # type: ignore
        T,
    ],
)
def test_date_that_pydantic_reads_in_its_own_way(claim: str, annotation: Any):
    """It would be written as a text, and a large number would be read as milliseconds."""
    model: Any = type(
        "Claims", (JWTClaims,), {"__annotations__": {claim: annotation}, claim: None}
    )
    with pytest.raises(TypeError, match=f"must declare '{claim}' as a JWTDatetimeInt"):
        read(forge({claim: NOW}), model)


def test_date_with_more_conditions():
    class Described(JWTClaims):
        iat: Annotated[JWTDatetimeInt, Field(description="A date")]
        nbf: Annotated[JWTDatetimeFloat | None, Field(description="A date")] = None
        exp: TypeAliasType("Date", JWTDatetimeFloat | T, type_params=(T,))[None]  # type: ignore
        seen: datetime | None = None  # not a date that is checked

    claims = {"iat": NOW, "nbf": NOW, "exp": NOW + DAY, "seen": "2026-01-02T00:00:00Z"}
    assert read(forge(claims), Described).to_dict()["exp"] == NOW + DAY


def test_headers_model_that_renames_a_checked_header():
    class Header(JOSEHeader):
        crit: list[str] | None = Field(None, alias="critical")

    with pytest.raises(TypeError, match="does not read and write 'crit'"):
        read(forge({}), headers_validation=Header)


class UncheckedExpiration(JWTBaseModel):
    sub: str
    exp: JWTDatetimeInt


class UncheckedStart(JWTBaseModel):
    starts_at: int = Field(0, alias="nbf")


class UncheckedPath(JWTBaseModel):
    expires: int = Field(0, validation_alias=AliasPath("exp"))


class ComputedExpiration(JWTBaseModel):
    """It would say that an expired token is valid for one more day."""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def exp(self) -> int:
        return NOW + DAY


class ComputedStart(JWTBaseModel):
    @computed_field(alias="nbf")  # type: ignore[prop-decorator]
    @property
    def starts_at(self) -> int:
        return 0


@pytest.mark.parametrize(
    ("model", "claim"),
    [
        (UncheckedExpiration, "exp"),
        (UncheckedStart, "nbf"),
        (UncheckedPath, "exp"),
        (ComputedExpiration, "exp"),
        (ComputedStart, "nbf"),
    ],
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


def test_long_list_of_wrong_items():
    """Headers are read before the signature is verified: one error is enough."""
    many = b",".join([b"1"] * 6000)
    with pytest.raises(HeadersValidationError) as caught:
        read(forge({}, b'{"alg":"HS256","crit":[%s]}' % many))
    assert len(caught.value.validation_errors) == 1
    with pytest.raises(ClaimsValidationError) as audience:
        read(forge(b'{"aud":[%s]}' % many))
    assert len(audience.value.validation_errors) == 2  # neither a text nor a list of them

    class Numbers(JWTClaims):
        numbers: list[str]

    with pytest.raises(ClaimsValidationError, match="and 5990 other errors") as own:
        read(forge(b'{"numbers":[%s]}' % many), Numbers)
    assert len(own.value.validation_errors) == 6000


class Email(BaseModel):
    kind: Literal["email"]


class Phone(BaseModel):
    kind: Literal["phone"]


class Contact(JWTClaims):
    contact: Annotated[Email | Phone, Field(discriminator="kind")]


class Homepage(JWTClaims):
    page: HttpUrl


def test_errors_and_warnings_do_not_show_the_value():
    secret = "alice@example.com"
    for payload, model in (
        ({"contact": {"kind": secret}}, Contact),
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
    assert get_paths_read(ByNameOnly)["tenant"] == [("tenant",)]


# ============================================================================
# A name is written once
# ============================================================================


class Computed(JWTClaims):
    @computed_field(alias="Tenant")  # type: ignore[prop-decorator]
    @property
    def tenant(self) -> str:
        return f"tenant of {self.sub}"


class StrictComputed(Computed):
    model_config = ConfigDict(extra="forbid")


class ReadsTid(JWTClaims):
    tenant: str | None = Field(None, validation_alias="tid")


class Holder(JWTClaims):
    inside: Computed


def read_names_written(token: bytes) -> list[str]:
    """Get all the names, also a repeated one, of the claims of a token."""
    text = urlsafe_b64decode(token.split(b".")[1])
    names: list[str] = []
    json.loads(text, object_pairs_hook=lambda pairs: names.extend(k for k, _ in pairs))
    return sorted(names)


@pytest.mark.parametrize("model", [Computed, StrictComputed])
@pytest.mark.parametrize("validation", [Validation.DEFAULT, Validation.DISABLE])
def test_computed_field_is_written_once(model: type[Computed], validation: Any):
    """RFC 7519, section 4: the names of the claims must be unique."""
    token = encode(model(sub="me"), SECRET_KEY, "HS256", validation=validation)
    assert read_names_written(token) == ["Tenant", "sub"]
    assert inspect(token).payload == {"sub": "me", "Tenant": "tenant of me"}


def test_computed_field_is_not_taken_from_a_token():
    claims = read(forge({"sub": "me", "Tenant": "other", "tenant": "x"}), Computed)
    assert claims.tenant == "tenant of me"
    renewed = claims.model_copy(update={"sub": "you"})
    for token in (
        encode(renewed, SECRET_KEY, "HS256"),
        encode(renewed, SECRET_KEY, "HS256", validation=Validation.DISABLE),
    ):
        assert read_names_written(token) == ["Tenant", "sub"]
        assert inspect(token).payload["Tenant"] == "tenant of you"


def test_computed_field_of_a_model_inside_another_one():
    token = encode(Holder(inside=Computed(sub="me")), SECRET_KEY, "HS256")
    assert read_names_written(token) == ["Tenant", "inside", "sub"]
    assert inspect(token).payload["inside"] == {"sub": "me", "Tenant": "tenant of me"}


@pytest.mark.parametrize("model", [Tenant, ReadsTid])
def test_claim_that_is_named_as_a_field(model: Any):
    """These models read their tenant in 'tid'. Another claim of the token is named as the
    field: it must not pass for the tenant, which was validated."""
    for payload, tenant in (
        ({"tid": "acme", "tenant": "other"}, {"tenant": "acme"}),
        ({"tenant": "other"}, {}),
    ):

        class Outside(JWTClaims):
            inside: model

        claims = read(forge(payload), model)
        assert claims.tenant == tenant.get("tenant")
        assert claims.to_dict() == tenant
        assert claims.model_extra == {}
        written = {model.model_fields["tenant"].serialization_alias or "tenant": "acme"}
        for validation in (Validation.DEFAULT, Validation.DISABLE):
            token = encode(claims, SECRET_KEY, "HS256", validation=validation)
            assert inspect(token).payload == (written if tenant else {})
        claims.revalidate()

        # also in a model inside another one
        claims = read(forge({"inside": payload}), Outside)
        assert claims.to_dict() == {"inside": tenant}
        assert claims.model_dump(exclude_none=True) == {"inside": tenant}
        assert inspect(encode(claims, SECRET_KEY, "HS256")).payload == {
            "inside": written if tenant else {}
        }


class TwoExpirations(JWTClaims):
    """with_expiration() would change one of them, and the reader would use the other."""

    expires_at: JWTDatetimeInt | None = Field(None, alias="exp")


class TwoSubjects(JWTClaims):
    account: str | None = Field(None, serialization_alias="sub")


class ComputedSubject(JWTClaims):
    @computed_field(alias="sub")  # type: ignore[prop-decorator]
    @property
    def account(self) -> str:
        return "me"


class TwoTenants(JWTClaims):
    tenant: str = Field(alias="tid")
    organization: str = Field("", serialization_alias="tid")


@pytest.mark.parametrize(
    ("model", "name"),
    [
        (TwoExpirations, "exp"),
        (TwoSubjects, "sub"),
        (ComputedSubject, "sub"),
        (TwoTenants, "tid"),
    ],
)
def test_two_fields_with_the_same_name(model: type[JWTClaims], name: str):
    claims = {"sub": "me", "exp": NOW + DAY, "tid": "acme"}
    for use in (
        lambda: model(**claims),
        lambda: read(forge(claims), model),
        lambda: encode(claims, SECRET_KEY, "HS256", validation=model),
    ):
        with pytest.raises(TypeError, match=f"has several fields written as '{name}'"):
            use()


def test_field_that_is_not_written_can_have_any_name():
    class Kept(JWTClaims):
        account: str = Field("", serialization_alias="sub", exclude=True)

    token = encode(Kept(sub="me", account="a"), SECRET_KEY, "HS256")
    assert inspect(token).payload == {"sub": "me"}


def test_claim_given_by_the_name_of_its_field():
    """The model does not read it, so the token would not have it."""
    message = "'tenant' must be given as 'tid', the name that Tenant reads"
    claims = {"sub": "me", "tenant": "acme"}
    for validation in (Tenant, ValidationConfig(model=Tenant)):
        with pytest.raises(ClaimsValidationError, match=message):
            encode(claims, SECRET_KEY, "HS256", validation=validation)
    with pytest.raises(ValidationError, match=message):
        Tenant(**claims)  # type: ignore[arg-type]
    # these ones read it
    for model in (TenantOrName, TenantWithChoices):
        assert model(**claims).tenant == "acme"  # type: ignore

    class InsideOrganization(JWTClaims):
        tenant: str | None = Field(None, validation_alias=AliasPath("org", 0, "id"))

    with pytest.raises(ValidationError, match=r"must be given as 'org\.0\.id'"):
        InsideOrganization(**claims)  # type: ignore[arg-type]


def test_claim_given_twice():
    claims = Tenant(tid="acme").model_copy(update={"tid": "other"})
    with pytest.raises(ClaimsValidationError, match="'tid' is given twice"):
        encode(claims, SECRET_KEY, "HS256")
    with pytest.raises(ValidationError, match="'tid' is given twice"):
        claims.revalidate()
    computed = Computed(sub="me")
    computed.Tenant = "other"  # type: ignore[attr-defined]
    for instance in (claims, computed):
        for write in (
            instance.to_json,
            lambda claims=instance: encode(
                claims, SECRET_KEY, "HS256", validation=Validation.DISABLE
            ),
        ):
            with pytest.raises((ValueError, InvalidPayloadError)):
                write()


class Exchanged(BaseModel):
    """The name of a field is the name in a token of the other one."""

    a: str = Field(alias="b")
    b: str = Field(alias="a")


class Cat(BaseModel):
    kind: Literal["cat"] = Field(alias="type")


class Dog(BaseModel):
    kind: Literal["dog"] = Field(alias="type")
    tenant: str = Field(validation_alias="tid", serialization_alias="tenant_id")


class ManyInside(JWTClaims):
    exchanged: Exchanged
    several: list[Exchanged] = Field(alias="list")
    pet: Annotated[Cat | Dog, Field(discriminator="kind")]


def test_models_inside_keep_their_names():
    names = {"a": "A", "b": "B"}
    claims = {"exchanged": names, "list": [names, names]}
    token = forge({**claims, "pet": {"type": "dog", "tid": "acme"}})
    decoded = read(token, ManyInside)
    assert (decoded.exchanged.a, decoded.exchanged.b) == ("B", "A")
    decoded.revalidate()
    for validation in (Validation.DEFAULT, Validation.DISABLE):
        token = encode(decoded, SECRET_KEY, "HS256", validation=validation)
        assert inspect(token).payload == {
            **claims,
            "pet": {"type": "dog", "tenant_id": "acme"},
        }


def test_to_dict_always_uses_the_names_of_the_fields():
    class ByAlias(JWTClaims):
        model_config = ConfigDict(serialize_by_alias=True)

        tenant: str = Field(alias="tid")

    assert ByAlias(tid="acme").to_dict() == {"tenant": "acme"}


def test_two_fields_that_exchange_their_names():
    class Exchanged(JWTClaims):
        a: str = Field(validation_alias="x", serialization_alias="y")
        b: str = Field(validation_alias="y", serialization_alias="x")

    claims = Exchanged.model_validate({"x": "A", "y": "B"})
    token = encode(claims, SECRET_KEY, "HS256")
    assert inspect(token).payload == {"y": "A", "x": "B"}


# ============================================================================
# Settings of pydantic
# ============================================================================


@pytest.mark.parametrize("number", [math.nan, math.inf, -math.inf])
def test_numbers_written_as_the_model_chooses(number: float):
    class Constants(JWTClaims):
        model_config = ConfigDict(ser_json_inf_nan="constants")

        ratio: float

    class Strings(JWTClaims):
        model_config = ConfigDict(ser_json_inf_nan="strings")

        ratio: float
        other: list[None]

    for validation in (Validation.DEFAULT, Validation.DISABLE):
        with pytest.raises(InvalidPayloadError, match="cannot be written as JSON"):
            encode(Constants(ratio=number), SECRET_KEY, "HS256", validation=validation)
        token = encode(
            Strings(ratio=number, other=[None]),
            SECRET_KEY,
            "HS256",
            validation=validation,
        )
        assert isinstance(inspect(token).payload["ratio"], str)

    named = JWTClaims(sub="Infinity and NaN")
    assert read(encode(named, SECRET_KEY, "HS256")).sub == named.sub


@pytest.mark.parametrize("options", [{"frozen": True}, {"validate_assignment": True}])
def test_model_that_controls_its_changes(options: Any):
    model = create_model(
        "Controlled", __base__=type("Base", (JWTClaims,), {"model_config": options})
    )
    token = forge({"sub": "me", "exp": NOW - 5})
    settings = ValidationConfig(model=model, now=datetime.fromtimestamp(NOW, UTC))
    with pytest.raises(TokenExpiredError):
        decode(token, SECRET_KEY, "HS256", validation=settings)
    settings = ValidationConfig(model=model, now=settings.now, leeway=60)
    claims = decode(token, SECRET_KEY, "HS256", validation=settings)
    renewed = encode(claims.with_expiration(minutes=5), SECRET_KEY, "HS256")
    assert inspect(renewed).payload == {"sub": "me", "exp": NOW + 300}


# ============================================================================
# An instance is signed as it is
# ============================================================================


class Address(BaseModel):
    zip_code: str = Field(alias="zipCode")

    @computed_field  # type: ignore[prop-decorator]
    @property
    def country(self) -> str:
        return "FR"


class Untyped(JWTClaims):
    anything: Any = None


class Prefixed(JWTClaims):
    """What it reads and what it writes are not the same."""

    @field_validator("sub")
    @classmethod
    def add_prefix(cls, value: str) -> str:
        return f"user:{value}"

    @field_serializer("jti")
    def write_jti(self, value: str) -> str:
        return f"id:{value}"


class WithDefault(JWTClaims):
    plan: str | None = "free"


ADDRESS = {"zipCode": "75001", "country": "FR"}


@pytest.mark.parametrize(
    ("claims", "payload"),
    [
        # a model where any value is accepted
        (JWTClaims(home=Address(zipCode="75001")), {"home": ADDRESS}),  # type: ignore
        (Untyped(anything=[Address(zipCode="75001")]), {"anything": [ADDRESS]}),
        (Untyped(anything={"a": Address(zipCode="75001")}), {"anything": {"a": ADDRESS}}),
        # changed once, not twice
        (Prefixed(sub="42", jti="7"), {"sub": "user:42", "jti": "id:7"}),
        # nothing is not the default value
        (WithDefault(plan=None), {}),
        (WithDefault(), {"plan": "free"}),
    ],
)
def test_instance_is_signed_as_it_is(claims: JWTClaims, payload: dict[str, Any]):
    text = claims.to_json()
    assert json.loads(text) == payload
    for validation in (Validation.DEFAULT, type(claims), Validation.DISABLE):
        token = encode(claims, SECRET_KEY, "HS256", validation=validation)
        assert urlsafe_b64decode(token.split(b".")[1]).decode() == text

    detached = encode(claims, SECRET_KEY, "HS256", detach_payload=True)
    for received in (text, claims):
        decode(detached, SECRET_KEY, "HS256", with_detached_payload=received)


def test_instance_of_headers_is_signed_as_it_is():
    class Header(JOSEHeader):
        @field_serializer("kid")
        def write_kid(self, value: str) -> str:
            return f"key:{value}"

    header = Header(alg="HS256", kid="1", home=Address(zipCode="75001"))  # type: ignore
    token = encode({}, SECRET_KEY, "HS256", headers=header)
    assert inspect(token).headers == json.loads(header.to_json())
    assert inspect(token).headers["kid"] == "key:1"
    assert inspect(token).headers["home"] == ADDRESS


def test_instance_of_another_model_is_changed_by_the_model():
    """As a dict is."""
    for claims in ({"sub": "42"}, JWTClaims(sub="42")):
        token = encode(claims, SECRET_KEY, "HS256", validation=Prefixed)
        assert inspect(token).payload == {"sub": "user:42"}


def test_instance_is_still_checked():
    class Limited(JWTClaims):
        level: int = 0

        @model_validator(mode="after")
        def check_level(self) -> "Limited":
            if self.level > 5:
                raise ValueError("level is too high")
            return self

    claims = Limited(level=5)
    encode(claims, SECRET_KEY, "HS256")
    for level in (6, "a", None):
        claims.level = level  # type: ignore[assignment]
        if level is None:  # the token will not have it, and its default value is correct
            assert inspect(encode(claims, SECRET_KEY, "HS256")).payload == {}
            continue
        with pytest.raises(ClaimsValidationError):
            encode(claims, SECRET_KEY, "HS256")
        with pytest.raises(ValidationError):
            claims.revalidate()


class Renewed(JWTClaims):
    exp: JWTDatetimeInt = Field(default_factory=lambda: datetime.fromtimestamp(NOW + 60))


@pytest.mark.parametrize("validation", [Validation.DEFAULT, Renewed])
def test_date_that_is_checked_but_not_signed(validation: Any):
    """The model gives a date in the place of None, so the claims are accepted. But the
    instance does not have it, so the token would never expire."""
    claims = Renewed(sub="me")
    assert inspect(encode(claims, SECRET_KEY, "HS256")).payload == claims.to_dict()
    changed = claims.model_copy()
    changed.exp = None  # type: ignore[assignment]
    for without in (
        changed,
        claims.model_copy(update={"exp": None}),
        Renewed.model_construct(sub="me", exp=None),
    ):
        with pytest.raises(InvalidPayloadError) as caught:
            encode(without, SECRET_KEY, "HS256", validation=validation)
        assert "'exp' claim is not written" in str(caught.value.__cause__)


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
def test_date_that_is_written_in_another_way(claim: str):
    class Other(JWTClaims):
        @field_serializer(claim, when_used="json")
        def write(self, value: Any) -> Any:
            return written

    written: Any = None
    date = NOW + 60 if claim == "exp" else NOW - 60
    for wrong in (None, str(date), date * 1000, date + 1, "2099-01-01", True):
        written = wrong
        for claims in ({claim: date}, Other(**{claim: date})):  # type: ignore[arg-type]
            with pytest.raises(InvalidPayloadError):
                encode(claims, SECRET_KEY, "HS256", validation=Other)
    written = date + 0.5
    encode({claim: date}, SECRET_KEY, "HS256", validation=Other)


@pytest.mark.parametrize("change", [None, 60, 10**8])
def test_date_that_the_model_changes_when_it_is_written(change: int | None):
    """The copy that is checked was changed too, so it agrees with the token. But neither has
    the date of the claims."""

    class Changed(JWTClaims):
        @model_serializer(mode="wrap")
        def write(self, handler: Any) -> dict[str, Any]:
            values = handler(self)
            values.pop("exp")
            return values if change is None else {**values, "exp": NOW + 60 + change}

    claims = {"sub": "me", "exp": NOW + 60}
    for given in (claims, Changed(**claims)):  # type: ignore[arg-type]
        with pytest.raises(InvalidPayloadError) as caught:
            encode(given, SECRET_KEY, "HS256", validation=Changed)
        assert "'exp' claim is not written" in str(caught.value.__cause__)


class Permission(BaseModel):
    level: int = Field(0, alias="lvl", le=10)


class Permitted(JWTClaims):
    one: Permission | None = Permission()
    several: list[Permission] = Field(default_factory=list)
    by_name: dict[str, Permission] = Field(default_factory=dict)


@pytest.mark.parametrize(
    "change",
    [
        {"one": {"lvl": 99}},
        {"several": [Permission(), {"lvl": 99}]},
        {"by_name": {"a": {"lvl": 99}}},
    ],
)
def test_dict_in_the_place_of_a_model(change: dict[str, Any]):
    """It was checked by the names of its fields, so nothing looked at 'lvl'."""
    claims = Permitted().model_copy(update=change)
    with pytest.raises(InvalidPayloadError) as caught:
        encode(claims, SECRET_KEY, "HS256")
    assert "in the place of a Permission" in str(caught.value.__cause__)
    # a model is checked again, also after a change
    permission = Permission(lvl=5)
    claims = Permitted(one=None, several=[permission], by_name={"a": permission})
    token = encode(claims, SECRET_KEY, "HS256")
    assert inspect(token).payload == {
        "several": [{"lvl": 5}],
        "by_name": {"a": {"lvl": 5}},
    }
    permission.level = 99
    with pytest.raises(ClaimsValidationError):
        encode(claims, SECRET_KEY, "HS256")


def test_model_construct_with_both_names():
    class Short(JWTClaims):
        tenant: str | None = Field(None, alias="tid", max_length=4)

    claims = Short.model_construct(tenant="ok", tid="much too long")
    with pytest.raises(InvalidPayloadError) as caught:
        encode(claims, SECRET_KEY, "HS256")
    assert "'tenant' must be given as 'tid'" in str(caught.value.__cause__)


def test_model_that_is_not_an_object():
    class AsList(JWTClaims):
        @model_serializer
        def write(self) -> list[str]:
            return ["exp"]

    class HeadersAsList(JOSEHeader):
        @model_serializer
        def write(self) -> list[str]:
            return ["alg"]

    for validation in (Validation.DEFAULT, Validation.DISABLE):
        with pytest.raises((InvalidPayloadError, ValidationError)):
            encode(AsList(), SECRET_KEY, "HS256", validation=validation)
        with pytest.raises((InvalidHeadersError, ValidationError)):
            encode(
                {},
                SECRET_KEY,
                "HS256",
                headers=HeadersAsList(alg="HS256"),
                headers_validation=validation,
            )


def test_types_that_json_does_not_have():
    """The bytes are decoded once, when they are read. A strict model must allow a type that
    a token can only have as a text."""

    class Encoded(JWTClaims):
        model_config = ConfigDict(strict=True)

        data: Base64Bytes = Field(strict=False)
        user_id: UUID = Field(strict=False)

    claims = read(forge({"data": "aGVsbG8=", "user_id": str(UUID(int=5))}), Encoded)
    assert claims.data == b"hello"
    claims.revalidate()
    again = read(encode(claims, SECRET_KEY, "HS256"), Encoded)
    assert (again.data, again.user_id) == (b"hello", UUID(int=5))
