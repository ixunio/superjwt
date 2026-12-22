import json
from typing import Any, cast

from pydantic import BaseModel, ValidationError, computed_field

from superjwt.algorithms import BaseJWSAlgorithm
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
from superjwt.shared import Alg, get_max_token_bytes
from superjwt.utils import (
    as_bytes,
    parse_json_object,
    trim_str,
    urlsafe_b64decode,
    urlsafe_b64encode,
)
from superjwt.validations import (
    JOSEHeader,
    Operation,
    Validation,
    ValidationConfig,
)


def jws_encode(
    headers: JOSEHeader | dict[str, Any] | None,
    payload_json: str,
    key: Key | bytes | str,
    jws_algorithm: BaseJWSAlgorithm[Key],
    *,
    headers_validation: type[JOSEHeader]
    | ValidationConfig
    | Validation.Flags
    | None = Validation.DEFAULT,
    detach_payload: bool = False,
) -> bytes:
    key = prepare_signing_key(key, jws_algorithm)

    segments = []

    if key.kid is not None:
        headers = add_key_id(headers, key.kid, jws_algorithm)

    if headers is None:
        segments.append(jws_algorithm.default_encoded_headers)
    else:
        validation = get_headers_validation(headers, headers_validation)
        try:
            headers_pydantic, headers_dict, _ = validation.run(headers, dump_dict=True)
        except ValidationError as e:
            raise HeadersValidationError(validation_errors=e.errors()) from e
        headers_pydantic = cast("JOSEHeader", headers_pydantic)
        segments.append(
            urlsafe_b64encode(
                json.dumps(headers_dict, separators=(",", ":")).encode("utf-8")
            )
        )
        # check algorithm match
        if headers_pydantic.alg != jws_algorithm.name:
            raise AlgorithmMismatchError(
                f"Algorithm in headers "
                f"'{trim_str(headers_pydantic.alg, 16)}' "
                f"does not match the encoding algorithm '{jws_algorithm.name}'"
            )

    # add payload
    segments.append(urlsafe_b64encode(payload_json.encode("utf-8")))

    # add signature
    segments.append(urlsafe_b64encode(jws_algorithm.sign(b".".join(segments), key)))

    if detach_payload:
        segments[1] = b""

    compact = b".".join(segments)
    check_compact_size(compact)

    return compact


def jws_decode(
    compact: bytes | str,
    key: Key | bytes | str,
    jws_algorithm: BaseJWSAlgorithm[Key],
    *,
    headers_validation: type[JOSEHeader]
    | ValidationConfig
    | Validation.Flags
    | None = Validation.DEFAULT,
    with_detached_payload: bytes | None = None,
) -> dict[str, Any]:
    check_compact_size(compact)

    key = prepare_verifying_key(key, jws_algorithm)

    # decode JWT token parts
    compact = compact_as_bytes(compact)
    encoded_headers, encoded_payload, encoded_signature = extract_parts(
        compact, with_detached_payload
    )
    if encoded_payload == b"":
        raise InvalidPayloadError(
            "Token has no payload. If it was sent separately, give it as detached payload"
        )

    # the default headers of an algorithm are valid by construction, so they only need their
    # algorithm checked, unless the caller has given a model that can ask for more
    find_alg = Alg.find_from_encoded_headers(encoded_headers)
    if find_alg is not None and any(
        headers_validation is nothing_more
        for nothing_more in (Validation.DEFAULT, Validation.DISABLE, None, JOSEHeader)
    ):
        check_algorithm_match(find_alg, jws_algorithm)

    # run full header decoding and validation
    else:
        headers = decode_raw_headers(encoded_headers)
        validate_headers_and_algorithm(headers, headers_validation, jws_algorithm)

    # decode signature
    signature = decode_raw_signature(encoded_signature)

    # verify signature
    signing_input = make_signing_input(encoded_headers, encoded_payload)
    verify_signature(signing_input, signature, key, jws_algorithm)

    # nothing is read from the payload before this point, and what is read is what was
    # signed, for a detached payload too
    return decode_raw_payload(encoded_payload)


def add_key_id(
    headers: JOSEHeader | dict[str, Any] | None,
    kid: str,
    jws_algorithm: BaseJWSAlgorithm[Key],
) -> JOSEHeader | dict[str, Any]:
    """Name the key in the headers, unless they already name one."""
    if headers is None:
        return {"alg": jws_algorithm.name, "typ": "JWT", "kid": kid}
    if isinstance(headers, dict):
        return headers if "kid" in headers else {**headers, "kid": kid}
    if isinstance(headers, JOSEHeader) and headers.kid is None:
        return headers.model_copy(update={"kid": kid})
    return headers


def read_key_id(compact: bytes | str) -> str | None:
    """Get the 'kid' of a token that is not verified yet."""
    check_compact_size(compact)
    encoded_headers, _, _ = extract_parts(compact_as_bytes(compact))
    headers = decode_raw_headers(encoded_headers)
    if "kid" not in headers:
        return None
    if not isinstance(headers["kid"], str):
        raise InvalidHeadersError("'kid' header must be a text")
    return headers["kid"]


def compact_as_bytes(compact: bytes | str) -> bytes:
    if isinstance(compact, str):
        try:
            return compact.encode("ascii")
        except UnicodeEncodeError:
            # not chained: the original error holds the whole token
            raise InvalidTokenError("Token must only contain ASCII characters") from None
    return as_bytes(compact)


def check_compact_size(compact: bytes | str) -> None:
    if len(compact) > get_max_token_bytes():
        raise SizeExceededError(
            f"Token size ({len(compact)} bytes) "
            f"exceeds maximum of {get_max_token_bytes()} bytes"
        )


def extract_parts(
    compact: bytes, with_detached_payload: bytes | None = None
) -> tuple[bytes, bytes, bytes]:
    try:
        signing_input, encoded_signature = compact.rsplit(b".", 1)
        encoded_header, encoded_payload = signing_input.split(b".")
    except ValueError as e:
        raise InvalidTokenError(
            "Token must have exactly 3 parts separated by dots"
        ) from e

    if with_detached_payload is not None:
        if encoded_payload != b"":
            raise InvalidTokenError("Detached payload conflict")
        encoded_payload = urlsafe_b64encode(with_detached_payload)

    return encoded_header, encoded_payload, encoded_signature


def _decode_dict_part(
    data: bytes, name: str, exc: type[Exception], unique_names: bool = False
) -> dict[str, Any]:
    try:
        return parse_json_object(data, unique_names)
    except TypeError as e:
        raise exc(f"{name} data does not result in a mapping") from e
    except ValueError as e:
        raise exc(f"{name} segment is not a valid JSON") from e


def decode_raw_headers(encoded_headers: bytes) -> dict[str, Any]:
    try:
        decoded = urlsafe_b64decode(encoded_headers)
    except ValueError as e:
        raise InvalidHeadersError("Headers are not encoded as a valid Base64url") from e
    # header names must be unique (RFC 7515, section 4)
    decoded_dict = _decode_dict_part(
        decoded, "headers", InvalidHeadersError, unique_names=True
    )
    return decoded_dict


def decode_raw_payload(encoded_payload: bytes) -> dict[str, Any]:
    if encoded_payload == b"":
        return {}

    try:
        decoded = urlsafe_b64decode(encoded_payload)
    except ValueError as e:
        raise InvalidPayloadError("Payload is not encoded as a valid Base64url") from e
    decoded_dict = _decode_dict_part(decoded, "payload", InvalidPayloadError)
    return decoded_dict


def decode_raw_signature(encoded_signature: bytes) -> bytes:
    try:
        return urlsafe_b64decode(encoded_signature)
    except ValueError as e:
        raise InvalidTokenError("Signature is not encoded as a valid Base64url") from e


def get_headers_validation(
    headers: JOSEHeader | dict[str, Any],
    headers_validation: type[JOSEHeader] | ValidationConfig | Validation.Flags | None,
) -> Validation:
    validation = Validation.get(headers, headers_validation, JOSEHeader, JOSEHeader)
    if not issubclass(validation.model, JOSEHeader):
        raise TypeError("The model for headers must inherit from JOSEHeader")
    return validation


def validate_headers_and_algorithm(
    headers: dict[str, Any],
    headers_validation: type[JOSEHeader] | ValidationConfig | Validation.Flags | None,
    jws_algorithm: BaseJWSAlgorithm[Key],
) -> None:
    validation = get_headers_validation(headers, headers_validation)
    if validation.enabled:
        # a model cannot tell null from a missing header
        if headers.get("crit", ...) is None:
            raise HeadersValidationError("'crit' header must not be null")
        try:
            validation.run(headers, operation=Operation.DECODE)
        except ValidationError as e:
            raise HeadersValidationError(validation_errors=e.errors()) from e

    # the algorithm as it is in the token, not as a model has read it
    check_algorithm_match(headers.get("alg"), jws_algorithm)


def check_algorithm_match(
    value: object,
    jws_algorithm: BaseJWSAlgorithm[Key],
) -> None:
    if value != jws_algorithm.name:
        shown = repr(trim_str(value, 16)) if isinstance(value, str) else type(value)
        raise AlgorithmMismatchError(
            f"JWS algorithm {shown} does not match expected '{jws_algorithm.name}'"
        )


def make_signing_input(encoded_headers: bytes, encoded_payload: bytes) -> bytes:
    return b".".join((encoded_headers, encoded_payload))


def verify_signature(
    signing_input: bytes, signature: bytes, key: Key, jws_algorithm: BaseJWSAlgorithm[Key]
) -> None:
    if not jws_algorithm.verify(
        signing_input,
        signature,
        key,
    ):
        raise SignatureVerificationError()


def prepare_signing_key(key: Key | bytes | str, algorithm: BaseJWSAlgorithm[Key]) -> Key:
    if not isinstance(key, Key):
        key = algorithm.key_type.import_signing_key(key)
    return key


def prepare_verifying_key(
    key: Key | bytes | str, algorithm: BaseJWSAlgorithm[Key]
) -> Key:
    if not isinstance(key, Key):
        key = algorithm.key_type.import_verifying_key(key)
    return key


class JWSToken(BaseModel):
    headers: dict[str, Any] = {}
    payload: dict[str, Any] = {}
    signature: bytes = b""

    encoded_headers: bytes = b""
    encoded_payload: bytes = b""
    encoded_signature: bytes = b""

    @computed_field
    @property
    def signing_input(self) -> bytes:
        return b".".join((self.encoded_headers, self.encoded_payload))

    @computed_field
    @property
    def compact(self) -> bytes:
        return b".".join(
            (
                self.encoded_headers,
                self.encoded_payload,
                self.encoded_signature,
            )
        )
