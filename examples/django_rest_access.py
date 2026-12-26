from dataclasses import dataclass
from typing import TYPE_CHECKING

from rest_framework.authentication import BaseAuthentication, get_authorization_header
from rest_framework.exceptions import APIException
from rest_framework.permissions import BasePermission
from rest_framework.request import Request

from access_tokens import AccessClaims, AccessError, check_token


if TYPE_CHECKING:
    from rest_framework.views import APIView


class Refused(APIException):
    def __init__(self, error: AccessError):
        super().__init__(error.detail)
        self.status_code = error.status
        # Django REST framework makes the headers of the response with these two
        self.auth_header = error.headers.get("WWW-Authenticate")
        self.wait = int(error.headers.get("Retry-After", 0))


@dataclass(frozen=True)
class TokenUser:
    """The user of a token, who may not be in the database of this application."""

    pk: str
    is_authenticated: bool = True


class TokenAuthentication(BaseAuthentication):
    def authenticate(self, request: Request) -> tuple[TokenUser, AccessClaims] | None:
        scheme, _, token = get_authorization_header(request).partition(b" ")
        if scheme.lower() != b"bearer" or not token:
            return None  # the permissions decide if a token is needed
        try:
            claims = check_token(token.decode("latin-1").strip())
        except AccessError as error:
            raise Refused(error) from None
        return TokenUser(claims.sub), claims

    def authenticate_header(self, request: Request) -> str:
        return "Bearer"


class HasScope(BasePermission):
    """Ask for a token with the scope in the 'required_scope' of the view."""

    def has_permission(self, request: Request, view: "APIView") -> bool:
        if not isinstance(request.auth, AccessClaims):
            return False
        try:
            # a view without 'required_scope' raises an error, so it stays closed
            request.auth.require_scope(view.required_scope)  # type: ignore[attr-defined]
        except AccessError as error:
            raise Refused(error) from None
        return True
