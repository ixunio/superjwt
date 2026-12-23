"""The rules of the caller about headers always run."""

from typing import Any, Literal

import pytest
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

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
    AlgorithmMismatchError,
    HeadersValidationError,
    InvalidHeadersError,
)

from . import tokens
from .tokens import SECRET_KEY, forge


def read(headers: dict[str, Any] | bytes, validation: Any = Validation.DEFAULT) -> None:
    tokens.read(forge(headers=headers), headers_validation=validation)


# ============================================================================
# A model is never skipped
# ============================================================================


class AccessTokenHeader(JOSEHeader):
    typ: Literal["at+jwt"]


class KeyIdHeader(JOSEHeader):
    kid: str


@pytest.mark.parametrize("model", [AccessTokenHeader, KeyIdHeader])
@pytest.mark.parametrize(
    "headers",
    [
        pytest.param({"alg": "HS256", "typ": "JWT"}, id="default"),
        pytest.param({"alg": "HS256"}, id="default-without-typ"),
        pytest.param({"typ": "JWT", "alg": "HS256"}, id="another-order"),
    ],
)
def test_default_headers_do_not_skip_the_model(
    headers: dict[str, Any], model: type[JOSEHeader]
):
    with pytest.raises(HeadersValidationError):
        read(headers, model)
    # the same headers are fine when nothing more is asked
    for validation in (Validation.DEFAULT, Validation.DISABLE, JOSEHeader):
        read(headers, validation)


def test_model_accepts_what_it_describes():
    read({"alg": "HS256", "typ": "at+jwt"}, AccessTokenHeader)
    read({"alg": "HS256", "typ": "JWT"}, JOSEHeader)
    read({"alg": "HS256", "kid": "a"}, KeyIdHeader)


def test_every_validation_checks_the_algorithm():
    class AnyAlgorithm(JOSEHeader):
        """A model that lies about the algorithm of the token."""

        alg: Literal["HS256"] = Field("HS256", validation_alias="ignored")

    for validation in (Validation.DEFAULT, Validation.DISABLE, JOSEHeader):
        for headers in ({"alg": "HS512"}, {"alg": "HS512", "typ": "JWT", "a": 1}):
            with pytest.raises(AlgorithmMismatchError):
                read(headers, validation)
    with pytest.raises(TypeError, match="does not read and write 'alg'"):
        read({"alg": "HS512"}, AnyAlgorithm)


@pytest.mark.parametrize(
    "validation",
    [
        JWTBaseModel,
        JWTClaims,
        ValidationConfig(),
        ValidationConfig(model=JOSEHeader),
        None,
    ],
)
def test_model_must_know_the_headers(validation: Any):
    """A ValidationConfig is about claims: headers have no time to check."""
    for headers in ({"alg": "HS256"}, {"alg": "HS256", "a": 1}, b"not even headers"):
        with pytest.raises(TypeError, match="inheriting from JOSEHeader"):
            read(headers, validation)
    for headers in (None, {"alg": "HS256"}, JOSEHeader(alg="HS256")):
        with pytest.raises(TypeError, match="inheriting from JOSEHeader"):
            encode(
                {}, SECRET_KEY, "HS256", headers=headers, headers_validation=validation
            )


@pytest.mark.parametrize("headers", [[], "alg", b"{}", JWTClaims(), 0])
def test_headers_of_another_type(headers: Any):
    with pytest.raises(TypeError, match="Headers must be"):
        encode({}, SECRET_KEY, "HS256", headers=headers)


# ============================================================================
# Critical headers
# ============================================================================


class RegionHeader(JOSEHeader):
    region: Literal["eu", "us"] | None = None


class AliasHeader(JOSEHeader):
    region: str | None = Field(None, alias="https://example.com/region")


class AliasOrNameHeader(AliasHeader):
    model_config = ConfigDict(populate_by_name=True)


class ChoicesHeader(JOSEHeader):
    region: str | None = Field(None, validation_alias=AliasChoices("region", "zone"))


class Base64Header(JOSEHeader):
    b64: bool | None = None


URL = "https://example.com/region"


@pytest.mark.parametrize(
    "model, headers",
    [
        (RegionHeader, {"region": "eu", "crit": ["region"]}),
        (AliasHeader, {URL: "eu", "crit": [URL]}),
        (AliasOrNameHeader, {URL: "eu", "crit": [URL]}),
        (AliasOrNameHeader, {"region": "eu", "crit": ["region"]}),
        (ChoicesHeader, {"region": "eu", "crit": ["region"]}),
        (ChoicesHeader, {"zone": "eu", "crit": ["zone"]}),
    ],
)
def test_critical_header_declared_by_the_model(
    model: type[JOSEHeader], headers: dict[str, Any]
):
    read({"alg": "HS256", **headers}, model)
    compact = encode(
        {},
        SECRET_KEY,
        Alg.HS256,
        headers={"alg": "HS256", **headers},
        headers_validation=Validation.DISABLE,
    )
    decode(compact, SECRET_KEY, Alg.HS256, headers_validation=model)
    # nobody else understands it
    with pytest.raises(HeadersValidationError, match="not declared in JOSEHeader"):
        read({"alg": "HS256", **headers})


@pytest.mark.parametrize(
    "model, headers, error",
    [
        (RegionHeader, {"crit": ["region"]}, "'region', which is missing"),
        (
            RegionHeader,
            {"region": None, "crit": ["region"]},
            "'region', which is missing",
        ),
        (RegionHeader, {"region": "asia", "crit": ["region"]}, "literal_error"),
        (
            RegionHeader,
            {"region": "eu", "crit": ["region", "zone"]},
            "'zone', which is not d",
        ),
        (RegionHeader, {"region": "eu", "crit": ["region"] * 2}, "must not repeat"),
        (RegionHeader, {"region": "eu", "z": 1, "crit": ["z"]}, "'z', which is not decl"),
        # the name in the model is not the name in the token
        (AliasHeader, {URL: "eu", "crit": ["region"]}, "'region', which is not decl"),
        (AliasHeader, {"region": "eu", "crit": ["region"]}, "'region', which is not d"),
        # not supported, so refused
        (ChoicesHeader, {"crit": ["zone"]}, "'zone', which is missing"),
        (ChoicesHeader, {"region": "eu", "crit": ["zone"]}, "'zone', which is missing"),
        (ChoicesHeader, {"region": "a", "zone": "b", "crit": ["zone"]}, "is not read"),
        (Base64Header, {"b64": False, "crit": ["b64"]}, "'b64', which is not supported"),
        (JOSEHeader, {"b64": False, "crit": ["b64"]}, "'b64', which is not supported"),
        (JOSEHeader, {"crit": []}, "non-empty"),
        (JOSEHeader, {"crit": None}, "must be a list"),
        (JOSEHeader, {"crit": "exp"}, "list_type"),
        (JOSEHeader, {"crit": [1]}, "string_type"),
        (JOSEHeader, {"crit": ["crit"]}, "standard header 'crit'"),
        (JOSEHeader, {"crit": ["alg"]}, "standard header 'alg'"),
        (JOSEHeader, {"jwk": {}, "crit": ["jwk"]}, "standard header 'jwk'"),
        (JOSEHeader, {"exp": 1, "crit": ["exp"]}, "'exp', which is not declared"),
    ],
)
def test_critical_header_refused(
    model: type[JOSEHeader], headers: dict[str, Any], error: str
):
    with pytest.raises(HeadersValidationError, match=error):
        read({"alg": "HS256", **headers}, model)


def test_critical_header_is_not_written_unless_declared():
    headers = {"alg": "HS256", "region": "eu", "crit": ["region"]}
    encode({}, SECRET_KEY, Alg.HS256, headers=headers, headers_validation=RegionHeader)
    encode({}, SECRET_KEY, Alg.HS256, headers=RegionHeader(**headers))
    with pytest.raises(HeadersValidationError):
        encode({}, SECRET_KEY, Alg.HS256, headers=headers)


# ============================================================================
# Repeated names
# ============================================================================


@pytest.mark.parametrize("validation", [Validation.DEFAULT, Validation.DISABLE])
@pytest.mark.parametrize(
    "headers",
    [
        b'{"alg":"none","alg":"HS256"}',
        b'{"alg":"HS256","alg":"HS256"}',
        b'{"alg":"HS256","kid":"a","kid":"b"}',
        b'{"alg":"HS256","\\u0061lg":"HS256"}',
        b'{"alg":"HS256","x":[{"a":1,"a":2}]}',
    ],
)
def test_repeated_header_is_refused(headers: bytes, validation: Any):
    """Another reader of the same token could use the other value."""
    with pytest.raises(InvalidHeadersError, match="not valid JSON"):
        read(headers, validation)


def test_critical_header_is_looked_for_in_what_is_written():
    """The name that the token has, not the one that the model reads."""

    class ZoneHeader(JOSEHeader):
        region: str | None = Field(
            None, validation_alias="region", serialization_alias="zone"
        )

    headers = {"alg": "HS256", "region": "eu", "crit": ["region"]}
    for given, model in ((headers, ZoneHeader), (ZoneHeader(**headers), ZoneHeader)):  # type: ignore
        with pytest.raises(HeadersValidationError, match="'region', which is missing"):
            encode({}, SECRET_KEY, "HS256", headers=given, headers_validation=model)


def test_critical_header_that_a_model_changes():
    class SplitHeader(JOSEHeader):
        region: str | None = None

        @field_validator("crit", mode="before")
        @classmethod
        def split(cls, value: Any) -> Any:
            return value.split() if isinstance(value, str) else ["region"]

    for crit in ("region", 1, {"region": 1}):
        with pytest.raises(HeadersValidationError, match="must be a list"):
            read({"alg": "HS256", "region": "eu", "crit": crit}, SplitHeader)
    for crit in ([1], [["region"]], ["region", "zone"]):
        with pytest.raises(HeadersValidationError, match="which is missing"):
            read({"alg": "HS256", "region": "eu", "crit": crit}, SplitHeader)


def test_headers_that_a_reader_would_refuse():
    class Twice(BaseModel):
        a: int = Field(1, serialization_alias="c")
        b: int = Field(2, serialization_alias="c")

    for headers in (
        {"alg": "HS256", "n": 10**5000},
        JOSEHeader(alg="HS256", twice=Twice()),  # type: ignore[call-arg]
    ):
        with pytest.raises(InvalidHeadersError, match="cannot be written as JSON"):
            encode({}, SECRET_KEY, "HS256", headers=headers)
