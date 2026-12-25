import asyncio
from collections.abc import Awaitable, Callable
from functools import wraps

from aiohttp import web

from access_tokens import AccessClaims, AccessError, check_access


Handler = Callable[[web.Request], Awaitable[web.StreamResponse]]
CheckedHandler = Callable[[web.Request, AccessClaims], Awaitable[web.StreamResponse]]

routes = web.RouteTableDef()


def require(scope: str) -> Callable[[CheckedHandler], Handler]:
    """Only call a handler with a token that has this scope, and give it the claims."""

    def decorator(handler: CheckedHandler) -> Handler:
        @wraps(handler)
        async def checked_handler(request: web.Request) -> web.StreamResponse:
            authorization = request.headers.get("Authorization")
            try:
                # in a thread, so a download of keys does not block the other requests
                claims = await asyncio.to_thread(check_access, authorization, scope)
            except AccessError as error:
                return web.json_response(
                    {"detail": error.detail},
                    status=error.status,
                    headers=error.headers,
                )
            return await handler(request, claims)

        return checked_handler

    return decorator


@routes.get("/orders")
@require("orders:read")
async def orders(request: web.Request, claims: AccessClaims) -> web.Response:
    return web.json_response({"user": claims.sub})


@routes.get("/health")
async def health(request: web.Request) -> web.Response:
    return web.json_response({"status": "ok"})


app = web.Application()
app.add_routes(routes)

if __name__ == "__main__":
    web.run_app(app, port=8000)
