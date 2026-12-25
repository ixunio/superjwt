"""The errors of SuperJWT.

SuperJWTError
├── InvalidTokenError                  the token must be refused
│   ├── SignatureVerificationError
│   ├── SizeExceededError
│   ├── UnknownKeyError
│   ├── InvalidHeadersError
│   │   ├── HeadersValidationError
│   │   └── AlgorithmMismatchError
│   └── InvalidPayloadError
│       └── ClaimsValidationError
│           ├── TokenExpiredError
│           └── TokenNotYetValidError
├── InvalidKeyError                    the key cannot be used
├── KeysUnavailableError               the published keys cannot be downloaded
└── InvalidAlgorithmError
    └── AlgorithmNotSupportedError

A mistake in the code of the caller, such as an argument of the wrong type, is a TypeError or
a ValueError.
"""

from collections.abc import Mapping, Sequence
from typing import Any

from superjwt.utils import describe_value, pydantic_validation_errors_to_str


class SecurityWarning(UserWarning):
    """Base class for warnings of security issues."""


class KeyLengthSecurityWarning(SecurityWarning):
    """Warning for a key that is too short, accepted because of allow_weak=True."""


class SuperJWTError(Exception):
    """Base class of the errors of SuperJWT."""

    error = "SuperJWT error"

    def __init__(self, message: str | None = None):
        if message is not None:
            self.error = message
        super().__init__(self.error)


class InvalidTokenError(SuperJWTError):
    """Base class of the errors about a token: its format, its signature or its content."""

    error = "Invalid token"


class _ModelValidationError(InvalidTokenError):
    """What a model has refused, with the details in 'validation_errors'."""

    error = "Validation failed"

    def __init__(
        self,
        message: str | None = None,
        validation_errors: Sequence[Mapping[str, Any]] | None = None,
    ):
        self.validation_errors = list(validation_errors or [])
        message = message or self.error
        if self.validation_errors:
            message += "\n" + pydantic_validation_errors_to_str(self.validation_errors)
        super().__init__(message)


class SignatureVerificationError(InvalidTokenError):
    """Raised when the signature is not the one of this content with this key."""

    error = "Signature verification failed, the token may have been tampered with"


class SizeExceededError(InvalidTokenError):
    """Raised when the token is larger than the limit, see set_max_token_bytes()."""

    error = "Token size is too large"


class InvalidHeadersError(InvalidTokenError):
    """Raised when the headers cannot be read or written, or are refused."""

    error = "Header data is invalid"


class HeadersValidationError(_ModelValidationError, InvalidHeadersError):
    """Raised when the model of the headers refuses them."""

    error = "Header validation failed"


class AlgorithmMismatchError(InvalidHeadersError):
    """Raised when the 'alg' header is not the algorithm given by the caller, in encode() or
    decode()."""

    error = "Algorithm mismatch in header"


class UnknownKeyError(InvalidTokenError):
    """Raised when a token names a key that is not in the set, or names none while the set
    has several. The name is in the attribute 'kid': it comes from the token, unverified."""

    error = "Token was signed with an unknown key"

    def __init__(self, kid: str | None = None):
        self.kid = kid
        super().__init__(
            "Token does not name its key with a 'kid', and there are several keys"
            if kid is None
            else f"Token was signed with an unknown key {describe_value(kid, 64)}"
        )

    def __reduce__(self) -> tuple[Any, ...]:  # for copy and pickle
        return type(self), (self.kid,)


class InvalidPayloadError(InvalidTokenError):
    """Raised when the claims cannot be read or written, or are refused."""

    error = "Payload data is invalid"


class ClaimsValidationError(_ModelValidationError, InvalidPayloadError):
    """Raised when the model of the claims refuses them."""

    error = "Claims validation failed"


class TokenExpiredError(ClaimsValidationError):
    """Raised when the token has expired, according to its 'exp' claim."""

    error = "Token has expired"


class TokenNotYetValidError(ClaimsValidationError):
    """Raised when the token is not valid yet, according to its 'nbf' claim."""

    error = "Token is not yet valid"


class InvalidAlgorithmError(SuperJWTError):
    """Raised when what is given as algorithm is not the name of one."""

    error = "Algorithm is invalid"


class AlgorithmNotSupportedError(InvalidAlgorithmError):
    """Raised for an algorithm that SuperJWT knows but does not support, such as EdDSA, or that
    the installed version of cryptography does not have."""

    error = "Algorithm not supported"


class InvalidKeyError(SuperJWTError):
    """Raised when a key is refused, or cannot be used for what is asked."""

    error = "Key is invalid"


class KeysUnavailableError(SuperJWTError):
    """Raised when a RemoteKeySet has no key to use, because its publisher does not answer or
    has no correct key. The token is not at fault: the same one can be accepted later."""

    error = "Published keys cannot be downloaded"
