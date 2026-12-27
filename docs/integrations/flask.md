---
title: JWT Authentication in Flask
description: Add JWT authentication to Flask with two complete examples, a login route that returns a token, and a decorator that verifies Auth0, Okta or Entra ID tokens.
---

# JWT Authentication in Flask

This guide protects a Flask application with JSON Web Tokens (JWT), using [SuperJWT](../index.md) to sign and verify them. There are two complete examples:

- **[Log your users in](#log-your-users-in)**: your application checks the password, makes the token and verifies it. Everything is in one file. Start here if you are new to JWT.
- **[Verify the tokens of an identity provider](#verify-the-tokens-of-an-identity-provider)**: Auth0, Okta, Microsoft Entra ID, Keycloak or your own login service makes the tokens, and your API verifies them. This is the usual choice in production.

You need Python 3.11 or newer:

```bash
pip install superjwt flask
```

## Log Your Users In

This application has two routes: `POST /login` gives a token to a user, and `GET /me` only answers to someone who has one.

```python title="flask_simple.py"
--8<-- "flask_simple.py"
```

### Run It

```bash
export SECRET_KEY=$(openssl rand -hex 32)
flask --app flask_simple run --port 8000
```

Then log in, and use the token that you receive:

```bash
curl -d "username=john&password=demo" http://localhost:8000/login
# {"access_token": "eyJhbGciOiJIUzI1NiIs...", "token_type": "bearer"}

curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIs..." http://localhost:8000/me
# {"username": "john"}
```

Without a correct token, `/me` answers `401 Unauthorized`.

This server is for development. In production, use a [WSGI server](https://flask.palletsprojects.com/en/stable/deploying/) such as Gunicorn.

### How It Works

- **`login()`** signs a token for 15 minutes with `SECRET_KEY`. Whoever has this secret can make tokens, so keep it out of your code.
- **`UserClaims`** says what a token must have: a user (`sub`) and an expiration (`exp`). A token without one of them is refused.
- **`get_claims()`** verifies the token. Call it at the start of each private view.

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

```python title="flask_production.py"
--8<-- "flask_production.py"
```

**4. Start it**, and call a route without a token:

```bash
flask --app flask_production run --port 8000

curl -i http://localhost:8000/orders
# HTTP/1.1 401 Unauthorized
# WWW-Authenticate: Bearer
```

### How It Works

- **`@require("orders:read")`** verifies the token and its scope, and gives the claims to the view as its first argument.
- **If you forget it**, the view does not receive the claims and fails, instead of being open.
- **Write it below `@app.get()`.** Flask registers the function that it receives, so a decorator above has no effect.
- **`refuse()`** makes the answer `401`, `403` or `503` when a token is not accepted.

## Next Steps

- [Find the settings of your identity provider](providers.md)
- [Understand what is checked, and test your routes](production.md)
- [Make your own login service](login-service.md), with key rotation and refresh tokens
- [Add your own claims](../user-guide.md#custom-models) to the token, validated by Pydantic
