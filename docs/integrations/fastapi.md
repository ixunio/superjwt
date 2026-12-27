---
title: JWT Authentication in FastAPI
description: Add JWT authentication to FastAPI with two complete examples, a login route with OAuth2PasswordBearer, and an API that verifies Auth0, Okta or Entra ID tokens.
---

# JWT Authentication in FastAPI

This guide protects a FastAPI application with JSON Web Tokens (JWT), using [SuperJWT](../index.md) to sign and verify them. There are two complete examples:

- **[Log your users in](#log-your-users-in)**: your application checks the password, makes the token and verifies it. Everything is in one file. Start here if you are new to JWT.
- **[Verify the tokens of an identity provider](#verify-the-tokens-of-an-identity-provider)**: Auth0, Okta, Microsoft Entra ID, Keycloak or your own login service makes the tokens, and your API verifies them. This is the usual choice in production.

You need Python 3.11 or newer:

```bash
pip install superjwt "fastapi[standard]"
```

## Log Your Users In

This application has two routes: `POST /login` gives a token to a user, and `GET /me` only answers to someone who has one.

```python title="fastapi_simple.py"
--8<-- "fastapi_simple.py"
```

### Run It

```bash
export SECRET_KEY=$(openssl rand -hex 32)
uvicorn fastapi_simple:app --port 8000
```

Then log in, and use the token that you receive:

```bash
curl -d "username=john&password=demo" http://localhost:8000/login
# {"access_token": "eyJhbGciOiJIUzI1NiIs...", "token_type": "bearer"}

curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIs..." http://localhost:8000/me
# {"username": "john"}
```

Without a correct token, `/me` answers `401 Unauthorized`.

You can also open <http://localhost:8000/docs> and click on *Authorize*: the documentation of FastAPI then sends the token for you.

### How It Works

- **`login()`** signs a token for 15 minutes with `SECRET_KEY`. Whoever has this secret can make tokens, so keep it out of your code.
- **`UserClaims`** says what a token must have: a user (`sub`) and an expiration (`exp`). A token without one of them is refused.
- **`get_claims()`** verifies the token. A route is private when it asks for the claims, as `me()` does with `Depends(get_claims)`.
- **`OAuth2PasswordBearer`** only reads the header, and adds the *Authorize* button. It does not verify anything.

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

```python title="fastapi_production.py"
--8<-- "fastapi_production.py"
```

**4. Start it**, and call a route without a token:

```bash
uvicorn fastapi_production:app --port 8000

curl -i http://localhost:8000/orders
# HTTP/1.1 401 Unauthorized
# WWW-Authenticate: Bearer
```

### How It Works

- **`require("orders:read")`** verifies the token and its scope, and gives the claims to the route.
- **`get_claims()` is not `async`, on purpose.** FastAPI then runs it in a thread, so the other requests do not wait while the keys of the provider are downloaded.
- **`HTTPBearer`** does not check anything here: it only adds the *Authorize* button to the documentation.

### Protect Several Routes at Once

Give the dependency to a router, and all its routes need the scope:

```python
from fastapi import APIRouter

router = APIRouter(prefix="/orders", dependencies=[require("orders:read")])
```

## Next Steps

- [Find the settings of your identity provider](providers.md)
- [Understand what is checked, and test your routes](production.md)
- [Make your own login service](login-service.md), with key rotation and refresh tokens
- [Add your own claims](../user-guide.md#custom-models) to the token, validated by Pydantic
