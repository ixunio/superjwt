```bash
pip install superjwt django
```

## Simple

One application that logs its users in, and verifies its own tokens. Add its secret to your settings:

```python title="settings.py"
--8<-- "django_settings.py:simple"
```

The views, which are also the list of URLs of this example:

```python title="django_simple.py"
--8<-- "django_simple.py"
```

Start it, then [try it](index.md#try-the-simple-examples):

```bash
export JWT_SECRET_KEY=$(openssl rand -hex 32)
python manage.py runserver 8000
```

If only browsers use your application, the sessions of Django are simpler than tokens, and a user can log out at once.

## Production

The tokens come from an identity provider, or from your own login service. Copy [`access_tokens.py`](production.md#verify-the-tokens-of-a-provider) next to this file, with its settings:

```python title="django_production.py"
--8<-- "django_production.py"
```

- `@require("orders:read")` verifies the token and its scope, and gives its claims to the view after the request. If you forget it, the view has no claims and fails, instead of being open.
- `claims.sub` is the user for the provider, and not a user of your database. If you need one, find it with this value and `claims.iss`, not with the email address, which can change.

## Django REST Framework

```bash
pip install superjwt djangorestframework
```

This one also uses [`access_tokens.py`](production.md#verify-the-tokens-of-a-provider). The authentication and the permission are in their own file, that the settings name:

```python title="django_rest_access.py"
--8<-- "django_rest_access.py"
```

```python title="settings.py"
--8<-- "django_settings.py:rest"
```

```python title="django_rest_production.py"
--8<-- "django_rest_production.py"
```

- **Every view is closed**, unless it asks for something else as `Health` does. A view without a `required_scope` raises an error.
- `request.auth` has the claims of the token, and `request.user.pk` the user for the provider.
- Keep the two classes away from your views: Django REST framework loads them while it loads its own views, so a single file would import itself.
