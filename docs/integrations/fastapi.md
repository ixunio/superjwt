```bash
pip install superjwt "fastapi[standard]"
```

## Simple

One application that logs its users in, and verifies its own tokens:

```python title="fastapi_simple.py"
--8<-- "fastapi_simple.py"
```

Start it, then [try it](index.md#try-the-simple-examples), or open <http://localhost:8000/docs> and use the *Authorize* button:

```bash
export SECRET_KEY=$(openssl rand -hex 32)
uvicorn fastapi_simple:app --port 8000
```

`OAuth2PasswordBearer` only reads the header, and shows the button in the documentation. `get_claims()` is what verifies the token, so every private route needs it.

## Production

The tokens come from an identity provider, or from your own login service. Copy [`access_tokens.py`](production.md#verify-the-tokens-of-a-provider) next to this file, with its settings:

```python title="fastapi_production.py"
--8<-- "fastapi_production.py"
```

- `require("orders:read")` verifies the token and its scope, and gives its claims to the route.
- `get_claims()` is not `async` on purpose. FastAPI then runs it in a thread, so the other requests do not wait when it downloads the keys of the provider.
- To protect several routes at once, use `APIRouter(dependencies=[require("orders:read")])`.
- `HTTPBearer` does not check anything here: it only shows the *Authorize* button in the documentation.
