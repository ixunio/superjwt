import json
from collections.abc import Iterable
from typing import TYPE_CHECKING

from werkzeug import Request, Response
from werkzeug.middleware.dispatcher import DispatcherMiddleware

from access_tokens import AccessClaims, AccessError, check_access


if TYPE_CHECKING:
    from _typeshed.wsgi import StartResponse, WSGIApplication, WSGIEnvironment


def json_response(
    body: dict[str, str], status: int = 200, headers: dict[str, str] | None = None
) -> Response:
    return Response(json.dumps(body), status, headers, mimetype="application/json")


class RequireScope:
    """Only let in the requests with a token that has this scope."""

    def __init__(self, app: "WSGIApplication", scope: str):
        self.app = app
        self.scope = scope

    def __call__(
        self, environ: "WSGIEnvironment", start_response: "StartResponse"
    ) -> Iterable[bytes]:
        try:
            claims = check_access(environ.get("HTTP_AUTHORIZATION"), self.scope)
        except AccessError as error:
            response = json_response(
                {"detail": error.detail}, error.status, error.headers
            )
            return response(environ, start_response)
        environ["access.claims"] = claims
        return self.app(environ, start_response)


@Request.application
def orders(request: Request) -> Response:
    claims: AccessClaims = request.environ["access.claims"]
    return json_response({"user": claims.sub})


@Request.application
def health(request: Request) -> Response:
    return json_response({"status": "ok"})


@Request.application
def not_found(request: Request) -> Response:
    return json_response({"detail": "Not found"}, 404)


app = DispatcherMiddleware(
    not_found,
    {
        "/orders": RequireScope(orders, "orders:read"),
        "/health": health,
    },
)
