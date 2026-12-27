---
title: JWT Authentication Examples for Python
description: Complete, tested examples of JWT authentication in Python for FastAPI, Flask, Django, Starlette, aiohttp and MCP servers, from a simple login to production.
---

# JWT Authentication Examples for Python

Protect the routes of your web application with JSON Web Tokens (JWT). Each guide has complete files to copy, and explains how they work. You need Python 3.11 or newer.

## Choose Your Framework

| Framework | Log your users in | Verify the tokens of a provider |
| --- | --- | --- |
| FastAPI | [Simple example](fastapi.md#log-your-users-in) | [Production example](fastapi.md#verify-the-tokens-of-an-identity-provider) |
| Flask | [Simple example](flask.md#log-your-users-in) | [Production example](flask.md#verify-the-tokens-of-an-identity-provider) |
| Django | [Simple example](django.md#log-your-users-in) | [Production example](django.md#verify-the-tokens-of-an-identity-provider) |
| Django REST framework | | [Production example](django-rest-framework.md) |
| Starlette | [Simple example](starlette.md#log-your-users-in) | [Production example](starlette.md#verify-the-tokens-of-an-identity-provider) |
| aiohttp | [Simple example](aiohttp.md#log-your-users-in) | [Production example](aiohttp.md#verify-the-tokens-of-an-identity-provider) |
| Werkzeug and other WSGI applications | [Simple example](werkzeug.md#log-your-users-in) | [Production example](werkzeug.md#verify-the-tokens-of-an-identity-provider) |
| MCP servers | | [Production example](mcp.md) |

All the files are in the [`examples/`](https://github.com/ixunio/superjwt/tree/main/examples) folder of the repository. They are tested each time SuperJWT changes, behind a real server, with good and bad tokens.

## Which Example Do You Need?

**Your application has its own users.** Take the simple example. When a user logs in, the application signs a token with a secret. When the token comes back, it verifies it with the same secret.

**Someone else logs your users in.** Take the production example. An identity provider such as Auth0 signs the tokens with its private key, and your application verifies them with the public key. It cannot make a token itself, so a leak of its settings does not let anyone in.

**Several of your applications share the same users.** Take the production example too, and write [your own login service](login-service.md): it plays the role of the identity provider.

In production, a request goes like this:

1. The user logs in at the identity provider, which gives an access token to the client: a website, a mobile application or a script.
2. The client sends this token with each request, in the `Authorization` header.
3. Your application verifies the token with the public keys of the provider, which it downloads from time to time.
4. It answers, or refuses the request.

```mermaid
sequenceDiagram
    participant Client
    participant Provider as Identity provider
    participant API as Your application
    Client->>Provider: Log in
    Provider-->>Client: Access token
    API->>Provider: Download the public keys
    Client->>API: Request with the token
    API->>API: Verify the token
    API-->>Client: Answer
```

## Go Further

- [Verify access tokens in production](production.md): what is checked and why, the errors, and how to test your routes.
- [Settings of the identity providers](providers.md): Auth0, Okta, Microsoft Entra ID, Amazon Cognito, Keycloak and Google.
- [Your own login service](login-service.md): sign tokens, replace a key, and use refresh tokens.

New to JSON Web Tokens? Read [the basics](../jwt/basics.md) first.
