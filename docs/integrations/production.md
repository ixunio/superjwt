---
title: Verify JWT Access Tokens With a JWKS in Python
description: Verify the JWT access tokens of Auth0, Okta, Entra ID or Keycloak in Python. Download the JWKS, check issuer, audience and scope, and test your routes.
---

# Verify JWT Access Tokens With a JWKS in Python

An identity provider signs access tokens with a private key, and publishes the matching public keys in a document named JWKS (JSON Web Key Set). This page shows how to verify such a token in Python, whatever your framework.

The [framework guides](index.md#choose-your-framework) all use the file below. Copy it once, then follow the guide of your framework.

## The Code

It needs no other package than SuperJWT:

```python title="access_tokens.py"
--8<-- "access_tokens.py"
```

Four environment variables tell it whom to trust. See the values for [your provider](providers.md):

| Variable | What it is | Example |
| --- | --- | --- |
| `AUTH_ISSUER` | Who makes the tokens | `https://login.example.com/` |
| `AUTH_AUDIENCE` | The name of your API at this provider | `https://api.example.com` |
| `AUTH_JWKS_URL` | Where the public keys are | `https://login.example.com/.well-known/jwks.json` |
| `AUTH_ALGORITHMS` | What the provider signs with. Optional | `RS256`, the default |

## What It Checks

A correct signature is not enough. A token enters only if all of these are correct:

- **The signature**, with a published key of the provider. The algorithm must be in `AUTH_ALGORITHMS`: the token does not choose it.
- **The issuer** (`iss`), which must be exactly `AUTH_ISSUER`, up to the last `/`.
- **The audience** (`aud`), which must be your API. The same keys sign the tokens of other applications: without this check, a token made for one of them also opens yours.
- **The expiration** (`exp`), which is required.
- **The scope**, which each route asks for. This also refuses ID tokens: they say who the user is, but have no scope and do not give access to an API.

## What the Client Receives

The answers follow [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3), the standard for these tokens:

| Request | Status | Header |
| --- | --- | --- |
| No token | `401` | `WWW-Authenticate: Bearer` |
| Refused token | `401` | `WWW-Authenticate: Bearer error="invalid_token"` |
| Good token, without the scope of the route | `403` | `WWW-Authenticate: Bearer error="insufficient_scope", scope="orders:read"` |
| No key could be downloaded | `503` | `Retry-After: 5` |

### Find Out Why a Token Is Refused

The client only learns that its token is refused. The reason is in the logs of your application, at the level `INFO`, without the token or its content:

| In the logs | What to check |
| --- | --- |
| `token is from another issuer` | `AUTH_ISSUER`, which is often wrong by the last `/` |
| `token is for another application` | `AUTH_AUDIENCE`, or the audience that the client asks for |
| `Token was signed with an unknown key` | `AUTH_JWKS_URL`, or a token of another environment |
| `Token has expired` | The client, which must ask for a new token |

To look inside a token while you develop, use [`inspect()`](../user-guide.md#inspecting-tokens).

/// warning
Do not remove a check to make a token pass. Change the settings of the provider, or your own.
///

## How It Keeps the Keys

- It downloads the keys at the first request, then every 10 minutes. One request does it while the others use the keys that they have.
- When a token names an unknown key, it downloads the keys again, because the provider may have a new one. It does so at most once a minute: anyone can send a token with an unknown key.
- When the provider does not answer, it uses the keys that it has for one day. Without any key, the answer is `503`: the token may be good, so the client must not throw it away.

The keys are public. Each process of your server has its own copy, and they need no shared cache.

## Test Your Routes

Do not disable the checks in your tests. Sign real tokens with a key of the tests, and give its public part to `access_tokens.py`. This example uses the test client of Flask, and the rest is the same for every framework:

```python title="test_your_routes.py"
--8<-- "tests/test_your_routes.py"
```

## Header or Cookie?

The examples read the token in the `Authorization` header. The code of your client adds this header, so another website cannot make the browser of a user send it.

A cookie is possible for a website, with more care, because the browser sends it by itself:

- Set `HttpOnly`, `Secure` and `SameSite=Lax`.
- Add a protection against [CSRF](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html), such as the one of your framework.
- Check that the token [fits in a cookie](../jwt/signing-algorithms.md#long-tokens-in-headers-and-cookies).
