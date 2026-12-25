"""Encode and decode tokens whose payload is a set of claims (JWT, RFC 7519)."""

from typing import Any, Literal, overload

from pydantic import ValidationError

from superjwt.algorithms import Alg
from superjwt.exceptions import ClaimsValidationError, InvalidPayloadError
from superjwt.jws import (
    JWSToken,
    decode_headers,
    decode_payload,
    decode_signature,
    jws_decode,
    jws_encode,
    read_key_id,
    split_compact,
)
from superjwt.keys import Key
from superjwt.keyset import KeySet
from superjwt.models import JOSEHeader, JWTBaseModel, JWTClaims, Operation
from superjwt.remote_keys import RemoteKeySet
from superjwt.utils import as_bytes
from superjwt.validations import (
    ClaimsValidation,
    HeadersValidation,
    ModelT,
    Validation,
    ValidationConfig,
    choose_claims_validation,
    construct_unvalidated,
    validate,
    write_json,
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
    """Write claims in a token, and sign it.

    Args:
        claims: The claims, in a dict or in an instance of a model. None for no claim.
        key: The key that signs: the secret of an HMAC algorithm, or a private key. As a Key,
            or as its content.
        algorithm: The algorithm to sign with.
        headers: The headers of the token. By default, only 'alg' and 'typ'. The 'kid' of the
            key is added, if it has one.
        validation: How to validate the claims before signing: with a model, with the options
            of a ValidationConfig, or with Validation.DEFAULT, which is the model of the
            claims, or JWTClaims for a dict. Validation.DISABLE does not validate them.
        headers_validation: How to validate the headers: with a model, or with
            Validation.DEFAULT, which is the model of the headers, or JOSEHeader for a dict.
            Validation.DISABLE does not validate them. The default headers are always valid,
            so nothing validates them.
        detach_payload: Leave the payload out of the token, to send it separately.

    Returns:
        The token in its compact form.

    Raises:
        InvalidPayloadError: The claims are refused by their model (ClaimsValidationError), or
            cannot be written as JSON.
        InvalidHeadersError: The same for the headers, or their 'alg' is another one.
        InvalidKeyError: The key is not valid, is too short, or does not fit the algorithm.
        SizeExceededError: The token is too large, see set_max_token_bytes().
    """
    if claims is None:
        claims = JWTBaseModel()
    elif not isinstance(claims, (JWTBaseModel, dict)):
        raise TypeError("Claims must be a JWTBaseModel instance, dict, or None")

    model, time_settings = choose_claims_validation(validation, claims)
    try:
        claims_json = write_json(claims, model, time_settings)
    except ValidationError as e:
        raise ClaimsValidationError(validation_errors=e.errors()) from None
    except ValueError as e:
        raise InvalidPayloadError("Claims cannot be written as JSON") from e

    return jws_encode(
        headers=headers,
        payload_json=claims_json,
        key=key,
        algorithm=Alg.get_algorithm(algorithm),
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
    validation: Literal[Validation.DEFAULT] = ...,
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
    """Verify the signature of a token, then validate its claims.

    The issuer and the audience are only checked by a model that asks for them: see "Check
    the Issuer and the Audience" in the user guide.

    Args:
        compact: The token, in its compact form.
        key: The key that verifies: the secret of an HMAC algorithm, or a public key. As a
            Key, or as its content.
        algorithm: The algorithm that the token must have. It is never chosen by the token.
        validation: How to validate the claims: with a model, with the options of a
            ValidationConfig, or with Validation.DEFAULT, which is JWTClaims.
            Validation.DISABLE only verifies the signature.
        headers_validation: How to validate the headers: with a model, or with
            Validation.DEFAULT, which is JOSEHeader. Validation.DISABLE only checks that
            their 'alg' is the algorithm.
        with_detached_payload: The payload, for a token that does not contain it. Best given
            as the exact text that was received. A dict is written as JSON without spaces,
            with its names in their order: it must be the order that was signed. encode()
            signs the claims of its model first: 'iss', 'sub', 'aud', 'iat', 'nbf', 'exp',
            'jti'.

    Returns:
        The claims, in an instance of the model that has validated them.

    Raises:
        InvalidTokenError: The token must be refused. This is the error to catch, and its
            subclasses say why, such as SignatureVerificationError, TokenExpiredError,
            TokenNotYetValidError, ClaimsValidationError or AlgorithmMismatchError.
        InvalidKeyError: The key is not valid, is too short, or does not fit the algorithm.
            This is a fault of the application, not of the token.
    """
    model, time_settings = choose_claims_validation(validation)

    # verify the signature, then read the claims
    claims = jws_decode(
        compact,
        key,
        Alg.get_algorithm(algorithm),
        headers_validation=headers_validation,
        with_detached_payload=None
        if with_detached_payload is None
        else detached_payload_as_bytes(with_detached_payload),
    )

    if model is None:
        return construct_unvalidated(claims)
    if issubclass(model, JWTClaims):
        # a model cannot tell null from a missing claim, but this one should be a date
        for name in JWTClaims._checked_names:
            if name in claims and claims[name] is None:
                raise ClaimsValidationError(f"'{name}' claim must not be null")
    try:
        return validate(claims, model, Operation.DECODE, time_settings)
    except ValidationError as e:
        raise ClaimsValidationError(validation_errors=e.errors()) from None


# for type checkers: the claims are an instance of the model that validates them
@overload
def decode_with_key_set(
    compact: bytes | str,
    keys: KeySet | RemoteKeySet,
    *,
    validation: Literal[Validation.DEFAULT] = ...,
    headers_validation: HeadersValidation = ...,
    with_detached_payload: DetachedPayload | None = ...,
) -> JWTClaims: ...


@overload
def decode_with_key_set(
    compact: bytes | str,
    keys: KeySet | RemoteKeySet,
    *,
    validation: type[ModelT] | ValidationConfig[ModelT],
    headers_validation: HeadersValidation = ...,
    with_detached_payload: DetachedPayload | None = ...,
) -> ModelT: ...


@overload
def decode_with_key_set(
    compact: bytes | str,
    keys: KeySet | RemoteKeySet,
    *,
    validation: ClaimsValidation,
    headers_validation: HeadersValidation = ...,
    with_detached_payload: DetachedPayload | None = ...,
) -> JWTBaseModel: ...


def decode_with_key_set(
    compact: bytes | str,
    keys: KeySet | RemoteKeySet,
    *,
    validation: ClaimsValidation = Validation.DEFAULT,
    headers_validation: HeadersValidation = Validation.DEFAULT,
    with_detached_payload: DetachedPayload | None = None,
) -> JWTBaseModel:
    """Decode a token with the key of a set that its 'kid' header names.

    The token only names the key. The algorithm is the one of the key, and a key or an
    address of keys written in the token (the 'jwk', 'jku', 'x5c' and 'x5u' headers) is
    never used.

    Args:
        compact: The token, in its compact form.
        keys: The keys that you trust for this token: a KeySet, or a RemoteKeySet for the
            keys that someone else publishes.
        validation: See decode().
        headers_validation: See decode().
        with_detached_payload: See decode().

    Returns:
        The claims, in an instance of the model that has validated them.

    Raises:
        InvalidTokenError: The token must be refused, as with decode(). An UnknownKeyError
            says that its key is not in the set.
        KeysUnavailableError: The keys of a RemoteKeySet cannot be downloaded. The token may
            be good: ask the client to try again later.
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
        if isinstance(payload, (JWTBaseModel, dict)):
            payload = write_json(payload)
        return as_bytes(payload)
    except UnicodeEncodeError:
        # not chained: the original error holds the whole payload
        raise InvalidPayloadError("Detached payload cannot be written as UTF-8") from None
    except ValueError as e:
        raise InvalidPayloadError("Detached payload cannot be written as JSON") from e


def inspect(compact: bytes | str) -> JWSToken:
    """Read a token WITHOUT verifying it, to debug.

    Never trust the result: anyone can write anything in a token.

    Args:
        compact: The token, in its compact form.

    Returns:
        The headers, the payload and the signature. The payload is empty if it is detached.
    """
    encoded_headers, encoded_payload, encoded_signature = split_compact(compact)
    return JWSToken(
        headers=decode_headers(encoded_headers),
        payload=decode_payload(encoded_payload) if encoded_payload else {},
        signature=decode_signature(encoded_signature),
        encoded_headers=encoded_headers,
        encoded_payload=encoded_payload,
        encoded_signature=encoded_signature,
    )
