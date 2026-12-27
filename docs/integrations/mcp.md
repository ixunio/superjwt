---
title: JWT Authentication for MCP Servers in Python
description: Protect a Python MCP server with OAuth access tokens. A complete example verifies JWTs from Auth0, Okta or Entra ID with the official MCP SDK and SuperJWT.
---

# JWT Authentication for MCP Servers in Python

An [MCP](https://modelcontextprotocol.io) server gives tools to AI applications. When it is available over HTTP, its [authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization) uses the access tokens of an identity provider such as Auth0, Okta or Keycloak. This guide verifies them with the official Python SDK and [SuperJWT](../index.md).

You need Python 3.11 or newer, and version 2 of the SDK:

```bash
pip install superjwt "mcp>=2" uvicorn
```

## Verify the Tokens of an Identity Provider

**1. Copy [`access_tokens.py`](production.md#the-code)** in your project. It downloads the keys of the provider, and checks the signature, the issuer, the audience and the expiration.

**2. Set the address of your provider**, with [the values for yours](providers.md). `AUTH_AUDIENCE` must be the public address of your MCP server, because this is what an MCP client asks a token for:

```bash
export AUTH_ISSUER=https://login.example.com/
export AUTH_AUDIENCE=https://api.example.com/mcp
export AUTH_JWKS_URL=https://login.example.com/.well-known/jwks.json
```

**3. Write your server.** This one has a tool that needs the scope `orders:read`:

```python title="mcp_production.py"
--8<-- "mcp_production.py"
```

**4. Start it**, and call it without a token:

```bash
uvicorn mcp_production:app --port 8000

curl -i -X POST http://localhost:8000/mcp
# HTTP/1.1 401 Unauthorized
# www-authenticate: Bearer resource_metadata="https://api.example.com/.well-known/..."
```

This header tells the MCP client where to log the user in.

## How It Works

- **The SDK** reads the header, asks `SuperJWTVerifier` about the token, checks the scope, and writes the answers `401` and `403`.
- **`get_access_token()`** gives a tool the token of the current request.
- **`RetryLater`** answers `503` when the keys of the provider cannot be downloaded, instead of an error that looks like a bug.

/// warning | Two mistakes to avoid
**Do not trust the model to say who the user is.** Use the `subject` of the token to choose what a tool can read, and never a user name that comes as an argument.

**Do not send this token to another API.** It is for your server only: ask your provider for another one.
///

## Next Steps

- [Find the settings of your identity provider](providers.md)
- [Understand what is checked, and test it](production.md)
- [Make your own login service](login-service.md), with key rotation and refresh tokens
