```bash
pip install superjwt starlette uvicorn python-multipart
```

## Simple

One application that logs its users in, and verifies its own tokens:

```python title="starlette_simple.py"
--8<-- "starlette_simple.py"
```

Start it, then [try it](index.md#try-the-simple-examples):

```bash
export SECRET_KEY=$(openssl rand -hex 32)
uvicorn starlette_simple:app --port 8000
```

## Production

The tokens come from an identity provider, or from your own login service. Copy [`access_tokens.py`](production.md#verify-the-tokens-of-a-provider) next to this file, with its settings:

```python title="starlette_production.py"
--8<-- "starlette_production.py"
```

- `RequireScope` is an [ASGI](https://asgi.readthedocs.io) middleware: it runs before the route, which finds the claims in `request.state.claims`. If you forget it on a route that needs the claims, the route fails instead of being open.
- To protect several routes at once, give it to a `Mount`: `Mount("/orders", routes=[...], middleware=[Middleware(RequireScope, "orders:read")])`.
- It also works with other ASGI frameworks, and with WebSockets: a connection without a good token is closed. The browser cannot send an `Authorization` header with a WebSocket, but the other clients can.
