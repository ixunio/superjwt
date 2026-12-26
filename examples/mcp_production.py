import asyncio

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from access_tokens import AUDIENCE, ISSUER, AccessError, check_token


class SuperJWTVerifier:
    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            # in a thread, so a download of keys does not block the other requests
            claims = await asyncio.to_thread(check_token, token)
        except AccessError as error:
            if error.status == 401:
                return None
            raise  # the token is not at fault: see RetryLater
        return AccessToken(
            token=token,
            client_id=claims.client_id or claims.sub,
            subject=claims.sub,
            scopes=claims.scopes,
            expires_at=int(claims.exp.timestamp()),
            resource=AUDIENCE,  # check_token() has found it in the token
            claims={"iss": claims.iss},
        )


class RetryLater:
    """Answer correctly when the keys of the provider cannot be downloaded."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await self.app(scope, receive, send)
        except AccessError as error:
            body = {"detail": error.detail}
            response = JSONResponse(body, error.status, error.headers)
            await response(scope, receive, send)


server = MCPServer(
    "orders",
    token_verifier=SuperJWTVerifier(),
    # model_validate() keeps the addresses as they are: AnyHttpUrl() can add a '/' to the
    # issuer, and a client then refuses it
    auth=AuthSettings.model_validate(
        {
            "issuer_url": ISSUER,
            "resource_server_url": AUDIENCE,  # the address of this server
            "validate_token_resource": True,
            "required_scopes": ["orders:read"],
        }
    ),
)


@server.tool()
def list_orders() -> str:
    """List the orders of the user."""
    token = get_access_token()
    assert token is not None  # the server refuses the requests without a token
    return f"Orders of {token.subject}"


# the default 'host' only accepts the requests that are for 'localhost'
app = server.streamable_http_app(host="0.0.0.0")
app.add_middleware(RetryLater)
