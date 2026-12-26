"""The MCP server: its library writes the HTTP responses, so it has its own tests."""

import asyncio
import json

import httpx2
import pytest
from mcp import Client as MCPClient
from mcp.client.streamable_http import streamable_http_client
from mcp.types import TextContent

from conftest import provider_key
from provider import AUDIENCE, ISSUER, Provider, make_key, make_token
from servers import Client, Response


pytestmark = pytest.mark.parametrize("client", ["mcp_production"], indirect=True)


def list_tools(client: Client, token: str | None = None) -> Response:
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    headers = {} if token is None else {"Authorization": f"Bearer {token}"}
    return client.send(
        "POST",
        "/mcp",
        json.dumps(message),
        Content_Type="application/json",
        Accept="application/json, text/event-stream",
        **headers,
    )


def test_tool_knows_the_user(client: Client, provider: Provider) -> None:
    async def call_tool() -> str:
        headers = {"Authorization": f"Bearer {make_token(provider_key)}"}
        url = f"http://127.0.0.1:{client.port}/mcp"
        async with (
            httpx2.AsyncClient(headers=headers) as http_client,
            MCPClient(
                streamable_http_client(url, http_client=http_client)
            ) as mcp_client,
        ):
            result = await mcp_client.call_tool("list_orders", {})
            assert isinstance(result.content[0], TextContent)
            return result.content[0].text

    assert asyncio.run(call_tool()) == "Orders of john"


def test_no_token(client: Client, provider: Provider) -> None:
    response = list_tools(client)
    assert response.status == 401
    assert "resource_metadata=" in response.headers["www-authenticate"]


@pytest.mark.parametrize(
    "token",
    [
        pytest.param("not-a-token", id="malformed"),
        pytest.param(make_token(make_key()), id="unknown key"),
        pytest.param(make_token(provider_key, exp=1), id="expired"),
        pytest.param(
            make_token(provider_key, aud="https://other.com"), id="audience"
        ),
    ],
)
def test_token_refused(client: Client, provider: Provider, token: str) -> None:
    response = list_tools(client, token)
    assert response.status == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]


def test_scope_refused(client: Client, provider: Provider) -> None:
    response = list_tools(client, make_token(provider_key, scope="profile"))
    assert response.status == 403
    assert 'error="insufficient_scope"' in response.headers["www-authenticate"]


def test_provider_down(client: Client, provider: Provider) -> None:
    provider.status = 500
    response = list_tools(client, make_token(provider_key))
    assert response.status == 503
    assert response.headers["retry-after"] == "5"
    assert "www-authenticate" not in response.headers


def test_public_domain(client: Client, provider: Provider) -> None:
    """The requests of the real clients are not for 'localhost'."""
    headers = {
        "Host": "api.example.com",
        "Authorization": f"Bearer {make_token(provider_key)}",
    }
    response = client.send("GET", "/mcp", **headers)
    assert response.status in (400, 405, 406)  # and not 421, which is a wrong host


def test_metadata(client: Client, provider: Provider) -> None:
    """The clients compare the issuer as a text: a '/' more, and they refuse it."""
    response = client.get("/.well-known/oauth-protected-resource")
    assert response.status == 200
    assert response.json()["resource"].removesuffix("/") == AUDIENCE
    assert response.json()["authorization_servers"] == [ISSUER]
