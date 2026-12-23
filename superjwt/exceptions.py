from collections.abc import Mapping, Sequence
from typing import Any

from superjwt.utils import pydantic_validation_errors_to_str, show


class SecurityWarning(UserWarning):
    """Base class for warnings of security issues."""


class KeyLengthSecurityWarning(SecurityWarning):
    """Warning for a key that is too short, accepted because of allow_weak=True."""


class SuperJWTError(Exception):
    """Base class for all SuperJWT related errors."""

    error = "SuperJWT error"

    def __init__(self, message: str | None = None):
        if message is not None:
            self.error = message
        super().__init__(self.error)


class InvalidTokenError(SuperJWTError):
    """Generic exception for incorrect token format or content,
    regardless of signature verification."""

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
    """Raised when signature verification fails despite token
    being valid in its format. The token may have been tampered with."""

    error = "Signature verification failed, the token may have been tampered with!"


class SizeExceededError(InvalidTokenError):
    """Raised when the token size exceeds the allowed limit."""

    error = "Token size is too large"


class InvalidHeadersError(InvalidTokenError):
    """Raised when the JWT headers are invalid."""

    error = "Header data is invalid"


class HeadersValidationError(_ModelValidationError, InvalidHeadersError):
    """Raised when a header validation fails."""

    error = "Header validation failed"


class AlgorithmMismatchError(InvalidHeadersError):
    """Raised during decoding when the algorithm in the JWT header
    does not match the expected registered algorithms."""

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
            else f"Token was signed with an unknown key {show(kid, 64)}"
        )

    def __reduce__(self) -> tuple[Any, ...]:  # for copy and pickle
        return type(self), (self.kid,)


class InvalidPayloadError(InvalidTokenError):
    """Raised when the JWT payload is invalid."""

    error = "Payload data is invalid"


class ClaimsValidationError(_ModelValidationError, InvalidPayloadError):
    """Raised when a claim validation fails."""

    error = "Claims validation failed"


class TokenExpiredError(ClaimsValidationError):
    """Raised when the token has expired based on its 'exp' claim."""

    error = "Token has expired"


class TokenNotYetValidError(ClaimsValidationError):
    """Raised when the token is not yet valid based on its 'nbf' claim."""

    error = "Token is not yet valid"


class InvalidAlgorithmError(SuperJWTError):
    """Base class for algorithm-related errors."""

    error = "Algorithm is invalid"


class AlgorithmNotSupportedError(InvalidAlgorithmError):
    """Raised when the specified algorithm is not supported."""

    error = "Algorithm not supported"


class InvalidKeyError(SuperJWTError):
    """Raised when a key is refused, or cannot be used for what is asked."""

    error = "Key is invalid"
