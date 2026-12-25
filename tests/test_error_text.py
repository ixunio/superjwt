"""The text of an error often ends up in logs: it does not contain the claims."""

import copy
import pickle
import traceback

import pytest
from pydantic import ByteSize, ValidationError

from superjwt import (
    Alg,
    JOSEHeader,
    JWTClaims,
    KeySet,
    Validation,
    decode,
    encode,
    import_jwk,
)
from superjwt.exceptions import (
    ClaimsValidationError,
    HeadersValidationError,
    InvalidKeyError,
    InvalidPayloadError,
    KeysUnavailableError,
    SuperJWTError,
    TokenExpiredError,
    UnknownKeyError,
)

from .tokens import SECRET_KEY, forge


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

    # neither in the traceback, where the error of pydantic would show the claims again
    assert exc.value.__cause__ is None
    assert EMAIL not in "".join(traceback.format_exception(exc.value))


def test_messages_of_pydantic_with_the_value():
    class Quota(JWTClaims):
        size: ByteSize

    compact = encode(
        {"size": f"3 {EMAIL}"}, SECRET_KEY, Alg.HS256, validation=Validation.DISABLE
    )
    with pytest.raises(ClaimsValidationError, match="unknown unit") as exc:
        decode(compact, SECRET_KEY, Alg.HS256, validation=Quota)
    assert "zoe" not in str(exc.value)


@pytest.mark.parametrize(
    ("payload", "cause"),
    [
        (b"\xff" + EMAIL.encode(), "JSON is not in UTF-8"),
        (b'{"a":"\\ud800%s"}' % EMAIL.encode(), "JSON has a lone surrogate"),
    ],
)
def test_payload_is_not_kept_in_the_error(payload: bytes, cause: str):
    """repr() of a UnicodeError shows the whole text."""
    with pytest.raises(InvalidPayloadError, match="not valid JSON") as exc:
        decode(forge(payload), SECRET_KEY, Alg.HS256)
    assert repr(exc.value.__cause__) == f"ValueError({cause!r})"


def test_claims_that_cannot_be_written_are_not_kept_in_the_error():
    claims = JWTClaims(sub="me")
    claims.exp = EMAIL  # type: ignore[assignment]
    for validation in (Validation.DEFAULT, Validation.DISABLE):
        with pytest.raises(InvalidPayloadError) as exc:
            encode(claims, SECRET_KEY, Alg.HS256, validation=validation)
        assert "write_date_as_int" in str(exc.value.__cause__)
        assert EMAIL not in "".join(traceback.format_exception(exc.value))

    detached = encode({}, SECRET_KEY, Alg.HS256, detach_payload=True)
    with pytest.raises(InvalidPayloadError) as exc:
        decode(detached, SECRET_KEY, Alg.HS256, with_detached_payload=f"\ud800{EMAIL}")
    assert EMAIL not in repr(exc.value.__cause__)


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


def test_document_of_keys_is_not_kept_in_the_error():
    """The text can be a private key, given by mistake."""
    cut = '{"kty":"oct","k":"' + EMAIL
    for text in (cut, f"[{EMAIL!r}]", b"\xff" + EMAIL.encode()):
        for read in (import_jwk, lambda text: KeySet.from_jwks(text, [Alg.RS256])):
            with pytest.raises(InvalidKeyError, match="not a valid JSON object") as exc:
                read(text)
            assert exc.value.__cause__ is None
            assert exc.value.__context__ is None


def test_errors_can_be_copied():
    """A framework can send an error from one process to another."""
    details = [{"type": "missing", "loc": ("sub",), "msg": "Field required"}]
    for error in (
        SuperJWTError(),
        InvalidKeyError("message"),
        KeysUnavailableError(),
        TokenExpiredError(),
        ClaimsValidationError(validation_errors=details),
        HeadersValidationError("message", validation_errors=details),
        UnknownKeyError("a"),
        UnknownKeyError(),
    ):
        for other in (pickle.loads(pickle.dumps(error)), copy.deepcopy(error)):
            assert type(other) is type(error)
            assert str(other) == str(error) != ""
            assert other.error == error.error
            for name in ("validation_errors", "kid"):
                assert getattr(other, name, "none") == getattr(error, name, "none")
