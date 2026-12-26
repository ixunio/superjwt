"""RequireScope of the Starlette example, around something else than a route."""

import asyncio
from typing import Any

import pytest
from starlette.types import Message, Receive, Scope, Send

from conftest import provider_key
from provider import Provider, make_token
from starlette_production import RequireScope


async def accept(scope: Scope, receive: Receive, send: Send) -> None:
    await send({"type": "websocket.accept", "user": scope["state"]["claims"].sub})


async def receive() -> Message:
    return {"type": "websocket.connect"}


def connect(headers: list[tuple[bytes, bytes]]) -> list[Any]:
    sent = []

    async def send(message: Message) -> None:
        sent.append(message)

    scope = {"type": "websocket", "headers": headers}
    asyncio.run(RequireScope(accept, "orders:read")(scope, receive, send))
    return sent


@pytest.mark.parametrize("claims", [None, {"exp": 1}, {"scope": "profile"}])
def test_websocket_refused(provider: Provider, claims: dict[str, Any] | None) -> None:
    headers = []
    if claims is not None:
        token = make_token(provider_key, **claims)
        headers.append((b"authorization", f"Bearer {token}".encode()))
    assert connect(headers) == [{"type": "websocket.close", "code": 1008}]


def test_websocket_accepted(provider: Provider) -> None:
    header = f"Bearer {make_token(provider_key)}".encode()
    sent = connect([(b"authorization", header)])
    assert sent == [{"type": "websocket.accept", "user": "john"}]
