"""Check the access tokens that an identity provider makes for this application.

All the production examples use this file, whatever their framework.
"""

import logging
import os

from pydantic import AliasChoices, Field, field_validator
from superjwt import JWTClaims, JWTDatetimeInt, RemoteKeySet, decode_with_key_set
from superjwt.exceptions import InvalidTokenError, KeysUnavailableError


ISSUER = os.environ["AUTH_ISSUER"]  # the exact 'iss' of the tokens
AUDIENCE = os.environ["AUTH_AUDIENCE"]  # the name of this application in their 'aud'
JWKS_URL = os.environ["AUTH_JWKS_URL"]  # where the provider publishes its keys
ALGORITHMS = os.environ.get("AUTH_ALGORITHMS", "RS256").split()  # only what it uses

# downloaded for the first token, then renewed: keep it as long as the application runs
provider_keys = RemoteKeySet(JWKS_URL, ALGORITHMS)

logger = logging.getLogger(__name__)


class AccessError(Exception):
    """The request must be refused, with this status and these headers."""

    def __init__(self, status: int, detail: str, headers: dict[str, str]):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.headers = headers


class AccessClaims(JWTClaims):
    """What a token must have to enter in this application."""

    iss: str
    sub: str
    aud: str | list[str]
    exp: JWTDatetimeInt
    # what the token allows, and for which client: the names depend on the provider
    scope: str | list[str] = Field("", validation_alias=AliasChoices("scope", "scp"))
    client_id: str | None = Field(
        None, validation_alias=AliasChoices("client_id", "azp", "cid")
    )

    @field_validator("iss")
    @classmethod
    def check_issuer(cls, iss: str) -> str:
        if iss != ISSUER:
            raise ValueError("token is from another issuer")
        return iss

    @field_validator("aud")
    @classmethod
    def check_audience(cls, aud: str | list[str]) -> str | list[str]:
        if AUDIENCE not in ([aud] if isinstance(aud, str) else aud):
            raise ValueError("token is for another application")
        return aud

    @property
    def scopes(self) -> list[str]:
        return self.scope.split() if isinstance(self.scope, str) else self.scope

    def require_scope(self, scope: str) -> None:
        if scope not in self.scopes:
            challenge = f'Bearer error="insufficient_scope", scope="{scope}"'
            raise AccessError(403, "Not allowed", {"WWW-Authenticate": challenge})


def check_token(token: str) -> AccessClaims:
    """Get the claims of a token.

    In async code, call it in a thread: it sometimes downloads the keys.
    """
    try:
        return decode_with_key_set(token, provider_keys, validation=AccessClaims)
    except InvalidTokenError as error:
        # the reason is for you: the client only learns that its token is refused
        logger.info("Token refused: %s", error)
        headers = {"WWW-Authenticate": 'Bearer error="invalid_token"'}
        raise AccessError(401, "Invalid token", headers) from None
    except KeysUnavailableError:
        # the token may be good, so the client must keep it
        raise AccessError(503, "Try again later", {"Retry-After": "5"}) from None


def check_access(authorization: str | None, scope: str) -> AccessClaims:
    """Get the claims of an Authorization header, whose token must have this scope."""
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise AccessError(401, "Token required", {"WWW-Authenticate": "Bearer"})
    claims = check_token(token.strip())
    claims.require_scope(scope)
    return claims
