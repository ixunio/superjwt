"""The rules of the caller about headers always run."""

import json
from typing import Any, Literal

import pytest
from pydantic import AliasChoices, ConfigDict, Field
from superjwt import (
    Alg,
    JOSEHeader,
    JWTBaseModel,
    JWTClaims,
    OctKey,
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
from superjwt.utils import urlsafe_b64encode


SECRET_KEY = "test-secret-key-32-bytes-long!!!"


def forge(headers: dict[str, Any] | bytes) -> bytes:
    """Sign a token as another JWT library would do, whatever its headers are."""
    if isinstance(headers, dict):
        headers = json.dumps(headers, separators=(",", ":")).encode("utf-8")
    signing_input = urlsafe_b64encode(headers) + b"." + urlsafe_b64encode(b"{}")
    signature = Alg.HS256.get_instance().sign(
        signing_input, OctKey.import_key(SECRET_KEY)
    )
    return signing_input + b"." + urlsafe_b64encode(signature)


def read(headers: dict[str, Any] | bytes, validation: Any = Validation.DEFAULT) -> None:
    decode(forge(headers), SECRET_KEY, Alg.HS256, headers_validation=validation)


# ============================================================================
# A model is never skipped
# ============================================================================


class AccessTokenHeader(JOSEHeader):
    typ: Literal["at+jwt"]


class KeyIdHeader(JOSEHeader):
    kid: str


@pytest.mark.parametrize("as_config", [False, True])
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
    headers: dict[str, Any], model: type[JOSEHeader], as_config: bool
):
    with pytest.raises(HeadersValidationError):
        read(headers, ValidationConfig(model=model) if as_config else model)
    # the same headers are fine when nothing more is asked
    for validation in (Validation.DEFAULT, Validation.DISABLE, None, JOSEHeader):
        read(headers, validation)


def test_model_accepts_what_it_describes():
    read({"alg": "HS256", "typ": "at+jwt"}, AccessTokenHeader)
    read({"alg": "HS256", "typ": "JWT"}, ValidationConfig(model=JOSEHeader))
    read({"alg": "HS256", "kid": "a"}, KeyIdHeader)


def test_every_validation_checks_the_algorithm():
    class AnyAlgorithm(JOSEHeader):
        """A model that lies about the algorithm of the token."""

        alg: Literal["HS256"] = Field("HS256", validation_alias="ignored")

    for validation in (
        Validation.DEFAULT,
        Validation.DISABLE,
        None,
        JOSEHeader,
        ValidationConfig(),
        ValidationConfig(enabled=False),
    ):
        for headers in ({"alg": "HS512"}, {"alg": "HS512", "typ": "JWT", "a": 1}):
            with pytest.raises(AlgorithmMismatchError):
                read(headers, validation)
    with pytest.raises(TypeError, match="does not read 'alg'"):
        read({"alg": "HS512"}, AnyAlgorithm)


@pytest.mark.parametrize("model", [JWTBaseModel, JWTClaims])
def test_model_must_know_the_headers(model: Any):
    for validation in (model, ValidationConfig(model=model)):
        with pytest.raises(TypeError, match="JOSEHeader"):
            read({"alg": "HS256", "a": 1}, validation)
        with pytest.raises(TypeError, match="JOSEHeader"):
            encode(
                {},
                SECRET_KEY,
                Alg.HS256,
                headers={"alg": "HS256"},
                headers_validation=validation,
            )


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
        headers_validation=None,
    )
    decode(compact, SECRET_KEY, Alg.HS256, headers_validation=model)
    # nobody else understands it
    with pytest.raises(HeadersValidationError, match="not declared in JOSEHeader"):
        read({"alg": "HS256", **headers})


@pytest.mark.parametrize(
    "model, headers, error",
    [
        (RegionHeader, {"crit": ["region"]}, "missing 'region'"),
        (RegionHeader, {"region": None, "crit": ["region"]}, "missing 'region'"),
        (RegionHeader, {"region": "asia", "crit": ["region"]}, "literal_error"),
        (RegionHeader, {"region": "eu", "crit": ["region", "zone"]}, "missing 'zone'"),
        (RegionHeader, {"region": "eu", "crit": ["region"] * 2}, "must not repeat"),
        (RegionHeader, {"region": "eu", "z": 1, "crit": ["z"]}, "'z', which is not decl"),
        # the name in the model is not the name in the token
        (AliasHeader, {URL: "eu", "crit": ["region"]}, "missing 'region'"),
        (
            AliasHeader,
            {"region": "eu", "crit": ["region"]},
            "'region', which is not decl",
        ),
        # not supported, so refused
        (ChoicesHeader, {"region": "eu", "crit": ["region"]}, "missing 'region'"),
        (Base64Header, {"b64": False, "crit": ["b64"]}, "'b64', which is not supported"),
        (JOSEHeader, {"b64": False, "crit": ["b64"]}, "'b64', which is not declared"),
        (JOSEHeader, {"crit": []}, "non-empty"),
        (JOSEHeader, {"crit": None}, "must not be null"),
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
    with pytest.raises(InvalidHeadersError, match="not a valid JSON"):
        read(headers, validation)
