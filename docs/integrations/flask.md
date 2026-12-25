```bash
pip install superjwt flask
```

## Simple

One application that logs its users in, and verifies its own tokens:

```python title="flask_simple.py"
--8<-- "flask_simple.py"
```

Start it, then [try it](index.md#try-the-simple-examples):

```bash
export SECRET_KEY=$(openssl rand -hex 32)
flask --app flask_simple run --port 8000
```

This server is for development. In production, use a [WSGI server](https://flask.palletsprojects.com/en/stable/deploying/) such as Gunicorn.

## Production

The tokens come from an identity provider, or from your own login service. Copy [`access_tokens.py`](production.md#verify-the-tokens-of-a-provider) next to this file, with its settings:

```python title="flask_production.py"
--8<-- "flask_production.py"
```

- `@require("orders:read")` verifies the token and its scope, and gives its claims to the view as the first argument. If you forget it, the view has no claims and fails, instead of being open.
- Put it **below** `@app.get()`: Flask registers the function that it receives, so a decorator above has no effect.
