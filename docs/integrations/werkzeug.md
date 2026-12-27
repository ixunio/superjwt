---
title: JWT Authentication for Werkzeug and WSGI
description: Protect Werkzeug, Bottle, Falcon or any other WSGI application with JWT. A small middleware verifies the tokens of Auth0, Okta or your own login service.
---

# JWT Authentication for Werkzeug and WSGI

This guide protects an application made with Werkzeug with JSON Web Tokens (JWT), using [SuperJWT](../index.md) to sign and verify them. The middleware of the second one works with any other WSGI framework too, such as Bottle, Falcon or Pyramid. For Flask, see [its own guide](flask.md). There are two complete examples:

- **[Log your users in](#log-your-users-in)**: your application checks the password, makes the token and verifies it. Everything is in one file. Start here if you are new to JWT.
- **[Verify the tokens of an identity provider](#verify-the-tokens-of-an-identity-provider)**: Auth0, Okta, Microsoft Entra ID, Keycloak or your own login service makes the tokens, and your API verifies them. This is the usual choice in production.

You need Python 3.11 or newer:

```bash
pip install superjwt werkzeug
```

## Log Your Users In

This application has two routes: `POST /login` gives a token to a user, and `GET /me` only answers to someone who has one.

```python title="werkzeug_simple.py"
--8<-- "werkzeug_simple.py"
```

### Run It

```bash
export SECRET_KEY=$(openssl rand -hex 32)
python -c "from werkzeug import run_simple; from werkzeug_simple import app; run_simple('localhost', 8000, app)"
```

Then log in, and use the token that you receive:

```bash
curl -d "username=john&password=demo" http://localhost:8000/login
# {"access_token": "eyJhbGciOiJIUzI1NiIs...", "token_type": "bearer"}

curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIs..." http://localhost:8000/me
# {"username": "john"}
```

Without a correct token, `/me` answers `401 Unauthorized`.

This server is for development. In production, use a WSGI server such as Gunicorn.

### How It Works

- **`login()`** signs a token for 15 minutes with `SECRET_KEY`. Whoever has this secret can make tokens, so keep it out of your code.
- **`UserClaims`** says what a token must have: a user (`sub`) and an expiration (`exp`). A token without one of them is refused.
- **`get_claims()`** verifies the token. Call it at the start of each private route.

/// warning | Before you use it for real
Replace the check of the password with your own users, and never store a password as text: keep a hash made by a library such as `argon2-cffi`. Serve the application over HTTPS, because anyone who sees a token can use it.
///

## Verify the Tokens of an Identity Provider

Here your application never sees a password. It receives an access token that someone else has signed, and verifies it with public keys.

**1. Copy [`access_tokens.py`](production.md#the-code)** in your project. All the frameworks share this file: it downloads the keys, and checks the signature, the issuer, the audience, the expiration and the scope.

**2. Set the address of your provider.** The values for [Auth0, Okta, Microsoft Entra ID, Cognito and Keycloak](providers.md) are listed for you:

```bash
export AUTH_ISSUER=https://login.example.com/
export AUTH_AUDIENCE=https://api.example.com
export AUTH_JWKS_URL=https://login.example.com/.well-known/jwks.json
```

**3. Protect your routes.** In this example, `/orders` needs a token with the scope `orders:read`, and `/health` is public:

```python title="werkzeug_production.py"
--8<-- "werkzeug_production.py"
```

**4. Start it**, and call a route without a token:

```bash
python -c "from werkzeug import run_simple; from werkzeug_production import app; run_simple('localhost', 8000, app)"

curl -i http://localhost:8000/orders
# HTTP/1.1 401 Unauthorized
# WWW-Authenticate: Bearer
```

### How It Works

- **`RequireScope`** is a [WSGI](https://peps.python.org/pep-3333/) middleware. It runs before the application, which finds the claims in `environ["access.claims"]`.
- **`DispatcherMiddleware`** sends `/orders`, and everything below it, to the protected application.

### Protect Any WSGI Application

Put the middleware around the application, whatever its framework:

```python
app = RequireScope(app, "orders:read")
```

## Next Steps

- [Find the settings of your identity provider](providers.md)
- [Understand what is checked, and test your routes](production.md)
- [Make your own login service](login-service.md), with key rotation and refresh tokens
- [Add your own claims](../user-guide.md#custom-models) to the token, validated by Pydantic
