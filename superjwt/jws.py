"""Sign and verify the compact form of a token (JWS, RFC 7515), whatever its claims mean."""

from typing import Any

from pydantic import BaseModel, ValidationError, computed_field

from superjwt.algorithms import ALGORITHM_NAME_BY_ENCODED_HEADERS, BaseJWSAlgorithm
from superjwt.exceptions import (
    AlgorithmMismatchError,
    HeadersValidationError,
    InvalidHeadersError,
    InvalidPayloadError,
    InvalidTokenError,
    SignatureVerificationError,
    SizeExceededError,
)
from superjwt.keys import Key
from superjwt.models import JOSEHeader, Operation, get_paths_read
from superjwt.utils import (
    describe_value,
    parse_json_object,
    urlsafe_b64decode,
    urlsafe_b64encode,
)
from superjwt.validations import (
    HeadersValidation,
    Validation,
    choose_headers_validation,
    validate,
    write_json,
)


_max_token_bytes = 16 * 1024


def set_max_token_bytes(max_bytes: int) -> None:
    """Set the maximum size of a token in bytes, for encode() and decode(). It is 16 KiB by
    default."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise TypeError("Maximum size must be a number of bytes")
    if max_bytes <= 0:
        raise ValueError("Maximum size must be a positive number of bytes")
    global _max_token_bytes
    _max_token_bytes = max_bytes


def get_max_token_bytes() -> int:
    """Get the maximum size of a token in bytes."""
    return _max_token_bytes


class JWSToken(BaseModel):
    """The parts of a token as inspect() reads them, without any verification."""

    headers: dict[str, Any]
    payload: dict[str, Any]
    signature: bytes

    encoded_headers: bytes
    encoded_payload: bytes
    encoded_signature: bytes

    @computed_field  # type: ignore[prop-decorator]
    @property
    def signing_input(self) -> bytes:
        """What the signature covers."""
        return b".".join((self.encoded_headers, self.encoded_payload))

    @computed_field  # type: ignore[prop-decorator]
    @property
    def compact(self) -> bytes:
        """The whole token."""
        return b".".join((self.signing_input, self.encoded_signature))


####################################################################
# sign


def jws_encode(
    headers: JOSEHeader | dict[str, Any] | None,
    payload_json: str,
    key: Key | bytes | str,
    algorithm: BaseJWSAlgorithm[Key],
    *,
    headers_validation: HeadersValidation = Validation.DEFAULT,
    detach_payload: bool = False,
) -> bytes:
    """Sign a payload, and get the token in its compact form."""
    headers_model = choose_headers_validation(headers_validation, headers)
    if not isinstance(key, Key):
        key = algorithm.key_type.import_signing_key(key)

    if key.kid is not None:
        headers = add_key_id(headers, key.kid, algorithm)
    if headers is None:
        encoded_headers = algorithm.default_encoded_headers
    else:
        encoded_headers = encode_headers(headers, headers_model, algorithm)
    encoded_payload = urlsafe_b64encode(payload_json.encode("utf-8"))

    signature = algorithm.sign(encoded_headers + b"." + encoded_payload, key)

    if detach_payload:
        encoded_payload = b""
    compact = b".".join((encoded_headers, encoded_payload, urlsafe_b64encode(signature)))
    check_compact_size(compact)
    return compact


def add_key_id(
    headers: JOSEHeader | dict[str, Any] | None,
    kid: str,
    algorithm: BaseJWSAlgorithm[Key],
) -> JOSEHeader | dict[str, Any]:
    """Name the key in the headers, unless they already name one."""
    if headers is None:
        return {"alg": algorithm.name, "typ": "JWT", "kid": kid}
    if isinstance(headers, dict):
        return headers if headers.get("kid") is not None else {**headers, "kid": kid}
    if isinstance(headers, JOSEHeader) and headers.kid is None:
        return headers.model_copy(update={"kid": kid})
    return headers


def encode_headers(
    headers: JOSEHeader | dict[str, Any],
    model: type[JOSEHeader] | None,
    algorithm: BaseJWSAlgorithm[Key],
) -> bytes:
    """Validate the headers with a model, if there is one, and encode them."""
    if not isinstance(headers, (JOSEHeader, dict)):
        raise TypeError("Headers must be a JOSEHeader instance, dict, or None")

    try:
        headers_json = write_json(headers, model).encode("utf-8")
        headers_written = parse_json_object(headers_json, unique_names=True)
    except ValidationError as e:
        raise HeadersValidationError(validation_errors=e.errors()) from None
    except ValueError as e:
        raise InvalidHeadersError("Headers cannot be written as JSON") from e
    check_raw_headers(headers_written, model, algorithm)
    return urlsafe_b64encode(headers_json)


####################################################################
# verify


def jws_decode(
    compact: bytes | str,
    key: Key | bytes | str,
    algorithm: BaseJWSAlgorithm[Key],
    *,
    headers_validation: HeadersValidation = Validation.DEFAULT,
    with_detached_payload: bytes | None = None,
) -> dict[str, Any]:
    """Verify a token, and get its payload.

    Nothing is read from the payload before the signature is verified, and what is read is
    what was signed, also for a detached payload.
    """
    headers_model = choose_headers_validation(headers_validation)
    if not isinstance(key, Key):
        key = algorithm.key_type.import_verifying_key(key)

    encoded_headers, encoded_payload, encoded_signature = split_compact(compact)
    if with_detached_payload is not None:
        if encoded_payload != b"":
            raise InvalidTokenError(
                "Token already has a payload, so it cannot be used with a detached one"
            )
        encoded_payload = urlsafe_b64encode(with_detached_payload)
    if encoded_payload == b"":
        raise InvalidPayloadError(
            "Token has no payload. If it was sent separately, give it as detached payload"
        )

    # the default headers of an algorithm are valid by construction, so they only need their
    # algorithm checked, unless the caller has given a model that can ask for more
    default_name = ALGORITHM_NAME_BY_ENCODED_HEADERS.get(encoded_headers)
    if default_name is not None and headers_model in (None, JOSEHeader):
        check_algorithm_match(default_name, algorithm)
    else:
        headers = decode_headers(encoded_headers)
        validate_headers(headers, headers_model)
        check_raw_headers(headers, headers_model, algorithm)

    signature = decode_signature(encoded_signature)
    if not algorithm.verify(encoded_headers + b"." + encoded_payload, signature, key):
        raise SignatureVerificationError()

    return decode_payload(encoded_payload)


def read_key_id(compact: bytes | str) -> str | None:
    """Get the 'kid' of a token that is not verified yet."""
    encoded_headers, _, _ = split_compact(compact)
    headers = decode_headers(encoded_headers)
    if "kid" not in headers:
        return None
    if not isinstance(headers["kid"], str):
        raise InvalidHeadersError("'kid' header must be a string")
    return headers["kid"]


def check_compact_size(compact: bytes | str) -> None:
    if len(compact) > _max_token_bytes:
        raise SizeExceededError(
            f"Token size ({len(compact)} bytes) exceeds maximum of "
            f"{_max_token_bytes} bytes"
        )


def split_compact(compact: bytes | str) -> tuple[bytes, bytes, bytes]:
    """Get the headers, the payload and the signature of a token, still encoded."""
    if not isinstance(compact, (bytes, str)):
        raise TypeError(f"Token must be bytes or str, not {type(compact).__name__}")
    check_compact_size(compact)
    if isinstance(compact, str):
        try:
            compact = compact.encode("ascii")
        except UnicodeEncodeError:
            # not chained: the original error holds the whole token
            raise InvalidTokenError("Token must only contain ASCII characters") from None
    segments = compact.split(b".", 3)
    if len(segments) != 3:
        raise InvalidTokenError("Token must have exactly 3 parts separated by dots")
    encoded_headers, encoded_payload, encoded_signature = segments
    return encoded_headers, encoded_payload, encoded_signature


def _decode_object(
    segment: bytes,
    subject: str,
    error: type[InvalidTokenError],
    unique_names: bool = False,
) -> dict[str, Any]:
    try:
        text = urlsafe_b64decode(segment)
    except ValueError as e:
        raise error(f"{subject} not valid Base64url") from e
    try:
        return parse_json_object(text, unique_names)
    except TypeError as e:
        raise error(f"{subject} not a JSON object") from e
    except ValueError as e:
        raise error(f"{subject} not valid JSON") from e


def decode_headers(encoded_headers: bytes) -> dict[str, Any]:
    # header names must be unique (RFC 7515, section 4)
    return _decode_object(
        encoded_headers, "Headers are", InvalidHeadersError, unique_names=True
    )


def decode_payload(encoded_payload: bytes) -> dict[str, Any]:
    return _decode_object(encoded_payload, "Payload is", InvalidPayloadError)


def decode_signature(encoded_signature: bytes) -> bytes:
    try:
        return urlsafe_b64decode(encoded_signature)
    except ValueError as e:
        raise InvalidTokenError("Signature is not valid Base64url") from e


def validate_headers(headers: dict[str, Any], model: type[JOSEHeader] | None) -> None:
    """Validate the headers of a token with a model, if there is one."""
    if model is None:
        return
    try:
        validate(headers, model, Operation.DECODE)
    except ValidationError as e:
        raise HeadersValidationError(validation_errors=e.errors()) from None


def check_raw_headers(
    headers: dict[str, Any],
    model: type[JOSEHeader] | None,
    algorithm: BaseJWSAlgorithm[Key],
) -> None:
    """Check the headers as they are in the token, not as a model has read or changed them."""
    check_algorithm_match(headers.get("alg"), algorithm)
    if model is not None and "crit" in headers:
        critical = headers["crit"]
        if not isinstance(critical, list):
            raise HeadersValidationError("'crit' header must be a list")
        ignored = set()  # a model reads only one of the names that a field can have
        for paths in get_paths_read(model).values():
            present = [path[0] for path in paths if path[0] in headers]
            ignored.update(present[1:])
        for name in critical:
            if not isinstance(name, str) or headers.get(name) is None:
                raise HeadersValidationError(
                    f"'crit' header lists {describe_value(name)}, which is missing"
                )
            if name in ignored:
                raise HeadersValidationError(
                    f"'crit' header lists {describe_value(name)}, which is not read"
                )


def check_algorithm_match(value: object, algorithm: BaseJWSAlgorithm[Key]) -> None:
    if value != algorithm.name:
        raise AlgorithmMismatchError(
            f"JWS algorithm {describe_value(value)} does not match "
            f"expected '{algorithm.name}'"
        )
