---
title: JWT Authentication in Django
description: Add JWT authentication to Django without another framework. Two complete examples, a login view that returns a token, and a decorator for Auth0 or Okta tokens.
---

# JWT Authentication in Django

This guide protects the views of a Django project with JSON Web Tokens (JWT), using [SuperJWT](../index.md) to sign and verify them. For an API made with Django REST framework, see [its own guide](django-rest-framework.md). There are two complete examples:

- **[Log your users in](#log-your-users-in)**: your application checks the password, makes the token and verifies it. Everything is in one file. Start here if you are new to JWT.
- **[Verify the tokens of an identity provider](#verify-the-tokens-of-an-identity-provider)**: Auth0, Okta, Microsoft Entra ID, Keycloak or your own login service makes the tokens, and your API verifies them. This is the usual choice in production.

/// note | Do you need tokens?
If only browsers use your application, the [sessions of Django](https://docs.djangoproject.com/en/stable/topics/auth/) are simpler, and a user can log out at once. Tokens are for mobile applications, scripts and other services.
///

You need Python 3.11 or newer:

```bash
pip install superjwt django
```

## Log Your Users In

Add a secret to your settings:

```python title="settings.py"
import os

--8<-- "django_settings.py:simple"
```

There are two views: `POST /login` gives a token to a user, and `GET /me` only answers to someone who has one. To keep the example short, the list of URLs is in the same file:

```python title="django_simple.py"
--8<-- "django_simple.py"
```

### Run It

Put this code in the `urls.py` of your project, then:

```bash
export JWT_SECRET_KEY=$(openssl rand -hex 32)
python manage.py runserver 8000
```

Then log in, and use the token that you receive:

```bash
curl -d "username=john&password=demo" http://localhost:8000/login
# {"access_token": "eyJhbGciOiJIUzI1NiIs...", "token_type": "bearer"}

curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIs..." http://localhost:8000/me
# {"username": "john"}
```

Without a correct token, `/me` answers `401 Unauthorized`.

### How It Works

- **`login()`** signs a token for 15 minutes with `JWT_SECRET_KEY`. It is not the `SECRET_KEY` of Django, so you can change one without the other.
- **`UserClaims`** says what a token must have: a user (`sub`) and an expiration (`exp`). A token without one of them is refused.
- **`me()`** verifies the token before it answers.
- **`@csrf_exempt`** is safe here because the token is not in a cookie: another website cannot make the browser send it.

/// warning | Before you use it for real
Check the password with [`authenticate()`](https://docs.djangoproject.com/en/stable/topics/auth/default/#authenticating-users) of `django.contrib.auth`, instead of the user of the example. Serve the application over HTTPS, because anyone who sees a token can use it.
///

## Verify the Tokens of an Identity Provider

Here your application never sees a password. It receives an access token that someone else has signed, and verifies it with public keys.

**1. Copy [`access_tokens.py`](production.md#the-code)** next to `manage.py`. All the frameworks share this file: it downloads the keys, and checks the signature, the issuer, the audience, the expiration and the scope.

**2. Set the address of your provider.** The values for [Auth0, Okta, Microsoft Entra ID, Cognito and Keycloak](providers.md) are listed for you:

```bash
export AUTH_ISSUER=https://login.example.com/
export AUTH_AUDIENCE=https://api.example.com
export AUTH_JWKS_URL=https://login.example.com/.well-known/jwks.json
```

**3. Protect your routes.** In this example, `/orders` needs a token with the scope `orders:read`, and `/health` is public. To keep it short, the list of URLs is in the same file, so you can put it in the `urls.py` of your project:

```python title="django_production.py"
--8<-- "django_production.py"
```

**4. Start it**, and call a route without a token:

```bash
python manage.py runserver 8000

curl -i http://localhost:8000/orders
# HTTP/1.1 401 Unauthorized
# WWW-Authenticate: Bearer
```

### How It Works

- **`@require("orders:read")`** verifies the token and its scope, and gives the claims to the view after the request.
- **If you forget it**, the view does not receive the claims and fails, instead of being open.

### Find the User in Your Database

`claims.sub` is the user at the provider, not a user of Django. If you need one, store `iss` and `sub` with your user, and look for both. Do not use the email address: it can change, or go to someone else.

## Next Steps

- [Find the settings of your identity provider](providers.md)
- [Understand what is checked, and test your routes](production.md)
- [Make your own login service](login-service.md), with key rotation and refresh tokens
- [Add your own claims](../user-guide.md#custom-models) to the token, validated by Pydantic
