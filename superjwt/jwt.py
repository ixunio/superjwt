from typing import Any, Literal, overload

from pydantic import ValidationError

from superjwt.exceptions import ClaimsValidationError, InvalidPayloadError
from superjwt.jws import (
    JWSToken,
    check_compact_size,
    compact_as_bytes,
    decode_raw_headers,
    decode_raw_payload,
    decode_raw_signature,
    extract_parts,
    jws_decode,
    jws_encode,
    read_key_id,
)
from superjwt.keys import Key
from superjwt.keyset import KeySet
from superjwt.shared import Alg
from superjwt.utils import as_bytes, dump_json_object
from superjwt.validations import (
    ClaimsValidation,
    HeadersValidation,
    JOSEHeader,
    JWTBaseModel,
    JWTClaims,
    ModelT,
    Operation,
    Validation,
    ValidationConfig,
    check_model_reads_a_token,
)


DetachedPayload = JWTBaseModel | dict[str, Any] | bytes | str


def encode(
    claims: JWTBaseModel | dict[str, Any] | None,
    key: Key | bytes | str,
    algorithm: Alg | str,
    *,
    headers: JOSEHeader | dict[str, Any] | None = None,
    validation: ClaimsValidation = Validation.DEFAULT,
    headers_validation: HeadersValidation = Validation.DEFAULT,
    detach_payload: bool = False,
) -> bytes:
    """Encode and sign the claims as a JWT token

    Args:
        claims (JWTBaseModel | dict[str, Any] | None): Claims to include in the JWT payload.
        key (Key | bytes | str): The key instance to sign the JWT with.
        algorithm (Algorithm): The algorithm to use for signing the JWT.
        headers (JOSEHeader | dict[str, Any] | None, opt.): Custom JWS headers to include
            in the JWT. Will use default JWS headers if not provided.
        validation (type[JWTBaseModel] | ValidationConfig | Validation.Flags | None, opt.):
            Validation configuration for claims. Can be a pydantic model class, a ValidationConfig
            instance, Validation.DEFAULT (uses default validation), Validation.DISABLE (no validation),
            or None (no validation).
        headers_validation (type[JOSEHeader] | ValidationConfig | Validation.Flags | None, opt.):
            Validation configuration for headers. Can be a pydantic model class, a ValidationConfig
            instance, Validation.DEFAULT (uses default validation), Validation.DISABLE (no validation),
            or None (no validation). Not used when there are no headers to validate: without
            custom headers, and with a key that has no 'kid'.
        detach_payload (bool, opt.): If True, indicates that the payload is detached from the JWT.

    Returns:
        bytes: the compact JWT token.
    """

    # prepare claims data and perform validation
    if claims is None:
        claims = JWTBaseModel()
    elif not isinstance(claims, (JWTBaseModel, dict)):
        raise TypeError("Claims must be a JWTBaseModel instance, dict, or None")

    claims_validation = Validation.get(claims, validation, JWTClaims, JWTBaseModel)

    try:
        _, _, claims_json = claims_validation.run(
            claims, operation=Operation.ENCODE, dump_json=True
        )
    except ValidationError as e:
        raise ClaimsValidationError(validation_errors=e.errors()) from e
    except ValueError as e:
        raise InvalidPayloadError("Claims cannot be written as JSON") from e

    # encode as JWS
    return jws_encode(
        headers=headers,
        payload_json=claims_json,
        key=key,
        jws_algorithm=Alg.get_algorithm(algorithm),
        headers_validation=headers_validation,
        detach_payload=detach_payload,
    )


# for type checkers: the claims are an instance of the model that validates them
@overload
def decode(
    compact: bytes | str,
    key: Key | bytes | str,
    algorithm: Alg | str,
    *,
    validation: Literal[Validation.Flags.DEFAULT] = ...,
    headers_validation: HeadersValidation = ...,
    with_detached_payload: DetachedPayload | None = ...,
) -> JWTClaims: ...


@overload
def decode(
    compact: bytes | str,
    key: Key | bytes | str,
    algorithm: Alg | str,
    *,
    validation: type[ModelT] | ValidationConfig[ModelT],
    headers_validation: HeadersValidation = ...,
    with_detached_payload: DetachedPayload | None = ...,
) -> ModelT: ...


@overload
def decode(
    compact: bytes | str,
    key: Key | bytes | str,
    algorithm: Alg | str,
    *,
    validation: ClaimsValidation,
    headers_validation: HeadersValidation = ...,
    with_detached_payload: DetachedPayload | None = ...,
) -> JWTBaseModel: ...


def decode(
    compact: bytes | str,
    key: Key | bytes | str,
    algorithm: Alg | str,
    *,
    validation: ClaimsValidation = Validation.DEFAULT,
    headers_validation: HeadersValidation = Validation.DEFAULT,
    with_detached_payload: DetachedPayload | None = None,
) -> JWTBaseModel:
    """Decode the JWT token with signature verification.

    Args:
        compact (bytes | str): The JWT compact token to decode.
        key (Key | bytes | str): The key instance to verify the JWT signature.
        algorithm (Algorithm): The algorithm to use for verifying the JWT.
        validation (type[JWTBaseModel] | ValidationConfig | Validation.Flags | None, opt.):
            Validation configuration for claims. Can be a pydantic model class, a ValidationConfig
            instance, Validation.DEFAULT (uses default validation), Validation.DISABLE (no validation),
            or None (no validation).
        headers_validation (type[JOSEHeader] | ValidationConfig | Validation.Flags | None, opt.):
            Validation configuration for headers. Can be a pydantic model class, a ValidationConfig
            instance, Validation.DEFAULT (uses default validation), Validation.DISABLE (no validation),
            or None (no validation).
        with_detached_payload (JWTBaseModel | dict[str, Any] | bytes | str | None, opt.):
            Detached payload, if the token was encoded without its payload. Best given as the
            exact text that was received. A dict is written as JSON without spaces, with
            its names in their order: it must be the order that was signed. encode() signs
            the claims of its model first ('iss', 'sub', 'aud', 'iat', 'nbf', 'exp', 'jti').

    Returns:
        JWTBaseModel: the claims, in an instance of the model used to validate them.
    """

    # verify the signature, then read the claims
    claims_dict = jws_decode(
        compact,
        key,
        Alg.get_algorithm(algorithm),
        headers_validation=headers_validation,
        with_detached_payload=None
        if with_detached_payload is None
        else detached_payload_as_bytes(with_detached_payload),
    )

    # validate claims. When the detached payload is an instance of the caller's own model,
    # this model is the default one and brings its own time and leeway.
    own_claims = (
        with_detached_payload if isinstance(with_detached_payload, JWTClaims) else None
    )
    claims_validation = Validation.get(
        claims_dict,
        validation,
        JWTClaims if own_claims is None else type(own_claims),
        JWTBaseModel,
        own_claims=own_claims,
    )
    try:
        claims_pydantic, _, _ = claims_validation.run(
            claims_dict, operation=Operation.DECODE
        )
    except ValidationError as e:
        raise ClaimsValidationError(validation_errors=e.errors()) from e
    check_model_reads_a_token(claims_validation.model)

    return claims_pydantic


# for type checkers: the claims are an instance of the model that validates them
@overload
def decode_with_key_set(
    compact: bytes | str,
    keys: KeySet,
    *,
    validation: Literal[Validation.Flags.DEFAULT] = ...,
    headers_validation: HeadersValidation = ...,
    with_detached_payload: DetachedPayload | None = ...,
) -> JWTClaims: ...


@overload
def decode_with_key_set(
    compact: bytes | str,
    keys: KeySet,
    *,
    validation: type[ModelT] | ValidationConfig[ModelT],
    headers_validation: HeadersValidation = ...,
    with_detached_payload: DetachedPayload | None = ...,
) -> ModelT: ...


@overload
def decode_with_key_set(
    compact: bytes | str,
    keys: KeySet,
    *,
    validation: ClaimsValidation,
    headers_validation: HeadersValidation = ...,
    with_detached_payload: DetachedPayload | None = ...,
) -> JWTBaseModel: ...


def decode_with_key_set(
    compact: bytes | str,
    keys: KeySet,
    *,
    validation: ClaimsValidation = Validation.DEFAULT,
    headers_validation: HeadersValidation = Validation.DEFAULT,
    with_detached_payload: DetachedPayload | None = None,
) -> JWTBaseModel:
    """Decode a JWT token with the key of a set that its 'kid' header names.

    The token only names the key. The algorithm is the one of the key, and a key or an
    address of keys written in the token (the 'jwk', 'jku', 'x5c' and 'x5u' headers) is
    never used.

    Args:
        compact (bytes | str): The JWT compact token to decode.
        keys (KeySet): The keys that you trust for this token.
        validation: See decode().
        headers_validation: See decode().
        with_detached_payload: See decode().

    Returns:
        JWTBaseModel: the claims, in an instance of the model used to validate them.

    Raises:
        UnknownKeyError: the key is not in the set. With keys that someone else publishes,
            this is when to read them again, but not too often: anyone can write any 'kid'.
    """
    key, algorithm = keys.find(read_key_id(compact))
    return decode(
        compact,
        key,
        algorithm,
        validation=validation,
        headers_validation=headers_validation,
        with_detached_payload=with_detached_payload,
    )


def detached_payload_as_bytes(payload: DetachedPayload) -> bytes:
    """Get the bytes that must have been signed for this payload."""
    if isinstance(payload, bytes):
        return payload
    try:
        if isinstance(payload, JWTBaseModel):
            payload = payload.to_json()
        elif isinstance(payload, dict):
            payload = dump_json_object(payload)
        return as_bytes(payload)
    except (TypeError, ValueError, RecursionError) as e:
        raise InvalidPayloadError("Detached payload cannot be written as JSON") from e


def inspect(compact: bytes | str) -> JWSToken:
    """Decode the JWT token without signature verification.
    For debugging purposes only. Never to be used in production.

    Args:
        compact (bytes | str): The JWT compact token to decode.

    Returns:
        JWSToken: a JWSToken instance representing the unsafe non-verified decoded JWT token.
    """

    check_compact_size(compact)
    token = JWSToken()

    # extract encoded parts
    token.encoded_headers, token.encoded_payload, token.encoded_signature = extract_parts(
        compact_as_bytes(compact)
    )

    # decode parts
    token.headers = decode_raw_headers(token.encoded_headers)
    token.payload = decode_raw_payload(token.encoded_payload)
    token.signature = decode_raw_signature(token.encoded_signature)

    return token
