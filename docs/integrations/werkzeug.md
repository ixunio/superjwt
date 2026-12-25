```bash
pip install superjwt werkzeug
```

## Simple

One application that logs its users in, and verifies its own tokens:

```python title="werkzeug_simple.py"
--8<-- "werkzeug_simple.py"
```

Start it, then [try it](index.md#try-the-simple-examples):

```bash
export SECRET_KEY=$(openssl rand -hex 32)
python -c "from werkzeug import run_simple; from werkzeug_simple import app; run_simple('localhost', 8000, app)"
```

This server is for development. In production, use a WSGI server such as Gunicorn.

## Production

The tokens come from an identity provider, or from your own login service. Copy [`access_tokens.py`](production.md#verify-the-tokens-of-a-provider) next to this file, with its settings:

```python title="werkzeug_production.py"
--8<-- "werkzeug_production.py"
```

- `RequireScope` is a [WSGI](https://peps.python.org/pep-3333/) middleware: it runs before the application, which finds the claims in `environ["access.claims"]`.
- It works with **any WSGI application**, whatever its framework (Bottle, Falcon, Pyramid...): `app = RequireScope(app, "orders:read")`.
- `DispatcherMiddleware` sends `/orders` and all that is below it to the protected application.
