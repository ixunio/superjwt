"""The text of an error often ends up in logs: it does not contain the claims."""

import traceback

import pytest
from pydantic import ValidationError
from superjwt import Alg, JOSEHeader, JWTClaims, Validation, decode, encode
from superjwt.exceptions import ClaimsValidationError, HeadersValidationError


SECRET_KEY = "test-secret-key-32-bytes-long!!!"
EMAIL = "zoe@example.com"


class StrictClaims(JWTClaims):
    age: int
    contact: dict[str, int]


CLAIMS = {"sub": "user123", "age": EMAIL, "contact": {"email": EMAIL}, "iss": [EMAIL]}


def test_claims_are_not_in_the_text_of_the_error():
    compact = encode(CLAIMS, SECRET_KEY, Alg.HS256, validation=Validation.DISABLE)
    with pytest.raises(ClaimsValidationError) as exc:
        decode(compact, SECRET_KEY, Alg.HS256, validation=StrictClaims)

    text = str(exc.value)
    assert EMAIL not in text
    assert EMAIL not in repr(exc.value)
    for name in ("iss", "age", "contact"):
        assert name in text
    assert "validation failed (int_parsing)" in text

    # neither in the error of pydantic, which is part of the traceback
    chain = [exc.value, exc.value.__cause__]
    lines = [traceback.format_exception_only(type(e), e) for e in chain if e]
    assert len(lines) == 2
    assert EMAIL not in str(lines)


def test_values_are_in_an_attribute():
    with pytest.raises(ClaimsValidationError) as exc:
        encode({"sub": 1}, SECRET_KEY, Alg.HS256)
    errors = exc.value.validation_errors
    assert [(e["loc"], e["input"]) for e in errors] == [(("sub",), 1)]
    assert ClaimsValidationError("message").validation_errors == []


def test_headers_are_not_in_the_text_of_the_error():
    with pytest.raises(HeadersValidationError) as exc:
        encode({}, SECRET_KEY, Alg.HS256, headers={"alg": "HS256", "kid": [EMAIL]})
    assert EMAIL not in str(exc.value)
    assert exc.value.validation_errors[0]["input"] == [EMAIL]
    assert HeadersValidationError("message").validation_errors == []


def test_models_do_not_show_values_either():
    for build in (lambda: JWTClaims(sub=[EMAIL]), lambda: JOSEHeader(alg=[EMAIL])):  # type: ignore
        with pytest.raises(ValidationError) as exc:
            build()
        assert EMAIL not in str(exc.value)
