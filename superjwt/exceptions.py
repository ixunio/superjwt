"""The errors of SuperJWT.

SuperJWTError
├── InvalidTokenError                  the token must be refused
│   ├── SignatureVerificationError
│   ├── SizeExceededError
│   ├── InvalidHeadersError
│   │   ├── HeadersValidationError
│   │   └── AlgorithmMismatchError
│   └── InvalidPayloadError
│       └── ClaimsValidationError
│           ├── TokenExpiredError
│           └── TokenNotYetValidError
├── InvalidKeyError                    the key cannot be used
└── InvalidAlgorithmError
    └── AlgorithmNotSupportedError

A mistake in the code of the caller, such as an argument of the wrong type, is a TypeError or
a ValueError.
"""

from collections.abc import Mapping, Sequence
from typing import Any

from superjwt.utils import pydantic_validation_errors_to_str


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
    """Raised for an algorithm that SuperJWT knows but does not support, such as EdDSA."""

    error = "Algorithm not supported"


class InvalidKeyError(SuperJWTError):
    """Raised when a key is refused, or cannot be used for what is asked."""

    error = "Key is invalid"
