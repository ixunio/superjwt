"""Check the access tokens that an identity provider makes for this application.

All the production examples use this file, whatever their framework.
"""

import logging
import os
import threading
import time
from collections.abc import Iterable
from http.client import HTTPException
from urllib.request import Request, urlopen

from pydantic import AliasChoices, Field, field_validator
from superjwt import JWTClaims, JWTDatetimeInt, KeySet, decode_with_key_set
from superjwt.exceptions import InvalidKeyError, InvalidTokenError, UnknownKeyError


ISSUER = os.environ["AUTH_ISSUER"]  # the exact 'iss' of the tokens
AUDIENCE = os.environ["AUTH_AUDIENCE"]  # the name of this application in their 'aud'
JWKS_URL = os.environ["AUTH_JWKS_URL"]  # where the provider publishes its keys
ALGORITHMS = os.environ.get("AUTH_ALGORITHMS", "RS256").split()  # only what it uses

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


class ProviderKeys:
    """The public keys of the provider: downloaded when needed, then renewed in time.

    A process needs only one, that all its threads can use.
    """

    RENEW_AFTER = (
        600  # seconds: a key that the provider removes is refused after that
    )
    KEEP_FOR = 86_400  # if the provider does not answer, until it is back
    PAUSE = 60  # between two downloads: anyone can send a token with an unknown key
    PAUSE_AFTER_ERROR = 5

    def __init__(self, url: str, algorithms: Iterable[str]):
        self._url = url
        self._algorithms = tuple(algorithms)
        self._lock = threading.Lock()
        self._keys: KeySet | None = None
        self._renew_at = self._drop_at = self._next_download_at = 0.0

    def decode(self, token: str) -> AccessClaims:
        keys = self._get()
        try:
            return decode_with_key_set(token, keys, validation=AccessClaims)
        except UnknownKeyError:
            # the provider may have a new key since the last download
            renewed_keys = self._get(renew=True)
            if renewed_keys is keys:
                raise
            return decode_with_key_set(token, renewed_keys, validation=AccessClaims)

    def _get(self, *, renew: bool = False) -> KeySet:
        must_wait = renew or self._keys is None
        # one thread downloads, and the others keep using the keys that they have
        if (must_wait or time.monotonic() >= self._renew_at) and self._lock.acquire(
            blocking=must_wait
        ):
            try:
                if time.monotonic() >= self._next_download_at:
                    self._download()
            finally:
                self._lock.release()

        keys = self._keys
        if keys is None:
            headers = {"Retry-After": str(self.PAUSE_AFTER_ERROR)}
            raise AccessError(503, "Try again later", headers)
        return keys

    def _download(self) -> None:
        # some providers refuse the default User-Agent of Python
        request = Request(self._url, headers={"User-Agent": "my-api"})
        try:
            with urlopen(request, timeout=5) as response:
                self._keys = KeySet.from_jwks(response.read(), self._algorithms)
        except (OSError, HTTPException, InvalidKeyError) as error:
            logger.warning("The keys of the provider cannot be renewed: %s", error)
            now = time.monotonic()
            self._next_download_at = now + self.PAUSE_AFTER_ERROR
            if now >= self._drop_at:
                self._keys = None
        else:
            now = time.monotonic()
            self._next_download_at = now + self.PAUSE
            self._renew_at = now + self.RENEW_AFTER
            self._drop_at = now + self.KEEP_FOR


provider_keys = ProviderKeys(JWKS_URL, ALGORITHMS)


def check_token(token: str) -> AccessClaims:
    """Get the claims of a token.

    In async code, call it in a thread: it sometimes downloads the keys.
    """
    try:
        return provider_keys.decode(token)
    except InvalidTokenError as error:
        # the reason is for you: the client only learns that its token is refused
        logger.info("Token refused: %s", error)
        headers = {"WWW-Authenticate": 'Bearer error="invalid_token"'}
        raise AccessError(401, "Invalid token", headers) from None


def check_access(authorization: str | None, scope: str) -> AccessClaims:
    """Get the claims of an Authorization header, whose token must have this scope."""
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise AccessError(401, "Token required", {"WWW-Authenticate": "Bearer"})
    claims = check_token(token.strip())
    claims.require_scope(scope)
    return claims
