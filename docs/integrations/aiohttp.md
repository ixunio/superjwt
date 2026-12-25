```bash
pip install superjwt aiohttp
```

## Simple

One application that logs its users in, and verifies its own tokens:

```python title="aiohttp_simple.py"
--8<-- "aiohttp_simple.py"
```

Start it, then [try it](index.md#try-the-simple-examples):

```bash
export SECRET_KEY=$(openssl rand -hex 32)
python aiohttp_simple.py
```

## Production

The tokens come from an identity provider, or from your own login service. Copy [`access_tokens.py`](production.md#verify-the-tokens-of-a-provider) next to this file, with its settings:

```python title="aiohttp_production.py"
--8<-- "aiohttp_production.py"
```

- `@require("orders:read")` verifies the token and its scope, and gives its claims to the handler after the request. If you forget it, the handler has no claims and fails, instead of being open.
- Put it **below** `@routes.get()`, which registers the function that it receives: a decorator above has no effect.
- `asyncio.to_thread()` keeps the server available when the keys of the provider are downloaded, which can take some seconds.
