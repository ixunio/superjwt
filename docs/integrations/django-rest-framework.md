---
title: JWT Authentication in Django REST Framework
description: Verify the JWT access tokens of Auth0, Okta or Entra ID in Django REST framework, with an authentication class, a scope permission, and views closed by default.
---

# JWT Authentication in Django REST Framework

This guide protects an API made with Django REST framework. The tokens come from an identity provider such as Auth0, Okta, Microsoft Entra ID or Keycloak, and [SuperJWT](../index.md) verifies them. For plain Django views, or to log your users in yourself, see [the guide for Django](django.md).

You need Python 3.11 or newer:

```bash
pip install superjwt djangorestframework
```

## Verify the Tokens of an Identity Provider

**1. Copy [`access_tokens.py`](production.md#the-code)** next to `manage.py`. All the frameworks share this file: it downloads the keys, and checks the signature, the issuer, the audience, the expiration and the scope.

**2. Set the address of your provider.** The values for [Auth0, Okta, Microsoft Entra ID, Cognito and Keycloak](providers.md) are listed for you:

```bash
export AUTH_ISSUER=https://login.example.com/
export AUTH_AUDIENCE=https://api.example.com
export AUTH_JWKS_URL=https://login.example.com/.well-known/jwks.json
```

**3. Add the authentication and the permission**, in another file next to `manage.py`:

```python title="django_rest_access.py"
--8<-- "django_rest_access.py"
```

**4. Use them for the whole project.** Add `"rest_framework"` to `INSTALLED_APPS`, then:

```python title="settings.py"
--8<-- "django_settings.py:rest"
```

**5. Write your views.** Each one says which scope it needs. To keep it short, the list of URLs is in the same file, so you can put it in the `urls.py` of your project:

```python title="django_rest_production.py"
--8<-- "django_rest_production.py"
```

**6. Start it**, and call a view without a token:

```bash
python manage.py runserver 8000

curl -i http://localhost:8000/orders
# HTTP/1.1 401 Unauthorized
# WWW-Authenticate: Bearer
```

## How It Works

- **Every view is closed**, unless it says otherwise as `Health` does. If you forget `required_scope`, the view raises an error instead of being open.
- **`request.auth`** has the claims of the token.
- **`request.user.pk`** is the user at the provider, not a user of Django. If you need one, store `iss` and `sub` with your user, and look for both. Do not use the email address: it can change, or go to someone else.
- **The two classes are not in the file of the views**, because Django REST framework loads them while it loads its own views. In a single file, they would import each other.

## Next Steps

- [Find the settings of your identity provider](providers.md)
- [Understand what is checked, and test your routes](production.md)
- [Make your own login service](login-service.md), with key rotation and refresh tokens
- [Add your own claims](../user-guide.md#custom-models) to the token, validated by Pydantic
