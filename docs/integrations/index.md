## Choose Your Framework

These examples protect the routes of an application with a token. Copy them and replace what they return.

| Framework | Simple | Production |
| --- | --- | --- |
| [FastAPI](fastapi.md) | ✅ | ✅ |
| [Starlette](starlette.md) | ✅ | ✅ |
| [Flask](flask.md) | ✅ | ✅ |
| [Django](django.md) | ✅ | ✅ |
| [Django REST framework](django.md#django-rest-framework) | - | ✅ |
| [aiohttp](aiohttp.md) | ✅ | ✅ |
| [Werkzeug](werkzeug.md), and any other WSGI application | ✅ | ✅ |
| [MCP servers](mcp.md) | - | ✅ |

They are complete files, in the [`examples/`](https://github.com/ixunio/superjwt/tree/main/examples) folder of the repository. The CI runs each of them behind a real server, and sends it good and bad tokens.

## Simple or Production?

**Simple** is for one application with its own users. It signs a token when a user logs in, then verifies it, with a single secret that no one else has. Everything is in one file.

**Production** is for an application that receives the tokens of an identity provider (Auth0, Okta, Microsoft Entra ID, Amazon Cognito, Keycloak...) or of your own login service. It only has public keys, so it cannot make a token. It also checks who made the token, for which application, and what it allows. The part that all the frameworks share is explained in [Production Setup](production.md).

```mermaid
sequenceDiagram
    participant Client
    participant Provider as Identity provider
    participant API as Your application
    Client->>Provider: Log in
    Provider-->>Client: Access token
    API->>Provider: Download the public keys, sometimes
    Client->>API: Request with the access token
    API->>API: Verify the token
    API-->>Client: Response
```

## What the Client Receives

The production examples all give the same answers, which follow [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3):

| Request | Status | Header |
| --- | --- | --- |
| No token | `401` | `WWW-Authenticate: Bearer` |
| Refused token | `401` | `WWW-Authenticate: Bearer error="invalid_token"` |
| Good token, but without the scope of this route | `403` | `WWW-Authenticate: Bearer error="insufficient_scope", scope="orders:read"` |
| The keys of the provider cannot be downloaded | `503` | `Retry-After: 5` |

The client does not learn why its token is refused. The reason is in the logs of your application, at the level `INFO`, without the token.

## Try the Simple Examples

They all have the same two routes. Start one as its page explains, then log in and use the token:

```bash
curl -d "username=john&password=demo" http://localhost:8000/login
# {"access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...", "token_type": "bearer"}

curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..." http://localhost:8000/me
# {"username": "john"}
```

The secret is in the environment variable `SECRET_KEY`. Make one with:

```bash
export SECRET_KEY=$(openssl rand -hex 32)
```
