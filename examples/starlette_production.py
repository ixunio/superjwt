from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.requests import HTTPConnection, Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from access_tokens import AccessClaims, AccessError, check_access


class RequireScope:
    """Only let in the requests with a token that has this scope."""

    def __init__(self, app: ASGIApp, token_scope: str):
        self.app = app
        self.token_scope = token_scope

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":  # the application starts or stops
            await self.app(scope, receive, send)
            return

        connection = HTTPConnection(scope)
        authorization = connection.headers.get("Authorization")
        try:
            # in a thread, so a download of keys does not block the other requests
            claims = await run_in_threadpool(
                check_access, authorization, self.token_scope
            )
        except AccessError as error:
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            body = {"detail": error.detail}
            response = JSONResponse(body, error.status, error.headers)
            await response(scope, receive, send)
            return

        connection.state.claims = claims
        await self.app(scope, receive, send)


async def orders(request: Request) -> JSONResponse:
    claims: AccessClaims = request.state.claims
    return JSONResponse({"user": claims.sub})


async def health(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


app = Starlette(
    routes=[
        Route(
            "/orders", orders, middleware=[Middleware(RequireScope, "orders:read")]
        ),
        Route("/health", health),
    ]
)
