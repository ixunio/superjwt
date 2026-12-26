---
title: JWT Settings for Auth0, Okta, Entra ID and Cognito
description: Verify JWT access tokens from Auth0, Okta, Microsoft Entra ID, Amazon Cognito, Keycloak or Google in Python, with the issuer, audience, JWKS URL and scopes.
---

# JWT Settings for Auth0, Okta, Entra ID and Cognito

This page has the settings of the main identity providers, to verify their access tokens with [`access_tokens.py`](production.md#the-code) and any [framework](index.md#choose-your-framework). Replace what is in capital letters.

For any other provider, open `https://ADDRESS-OF-THE-PROVIDER/.well-known/openid-configuration` in a browser. Copy `issuer` in `AUTH_ISSUER` and `jwks_uri` in `AUTH_JWKS_URL`, exactly as they are written. **Never read them from a token**: whoever forges a token would choose them.

## Auth0

```bash
export AUTH_ISSUER=https://YOUR-TENANT.us.auth0.com/  # with the last /
export AUTH_AUDIENCE=https://api.example.com  # the Identifier of your API
export AUTH_JWKS_URL=https://YOUR-TENANT.us.auth0.com/.well-known/jwks.json
```

- The client must [ask for your API](https://auth0.com/docs/secure/tokens/access-tokens/get-access-tokens) with the `audience` parameter. Otherwise its access token is not a JWT, and is refused.
- With role-based access control, the `scope` of the token has the permissions that the client asks for and that the user has. To accept all the permissions of the user, turn on [*Add Permissions in the Access Token*](https://auth0.com/docs/get-started/apis/enable-role-based-access-control-for-apis), and read them instead of `scope`. In `access_tokens.py`, put `"permissions"` **first**, because only the first name that is found is used:

```python
scope: str | list[str] = Field(
    "", validation_alias=AliasChoices("permissions", "scope")
)
```

## Okta

```bash
export AUTH_ISSUER=https://YOUR-DOMAIN.okta.com/oauth2/default
export AUTH_AUDIENCE=api://default  # the Audience of the authorization server
export AUTH_JWKS_URL=https://YOUR-DOMAIN.okta.com/oauth2/default/v1/keys
```

- `default` is the ID of a *custom authorization server*. If you have another one, use its ID and its audience, which are in the Admin Console.
- The tokens of the *org* authorization server, whose issuer has no `/oauth2/`, are [not for your own API](https://developer.okta.com/docs/concepts/auth-servers/).
- The scopes are in `scp`, as a list, which `access_tokens.py` reads.

## Microsoft Entra ID

```bash
export AUTH_ISSUER=https://login.microsoftonline.com/YOUR-TENANT-ID/v2.0
export AUTH_AUDIENCE=CLIENT-ID-OF-YOUR-API
export AUTH_JWKS_URL=https://login.microsoftonline.com/YOUR-TENANT-ID/discovery/v2.0/keys
```

- In the manifest of your API, set [`requestedAccessTokenVersion`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-microsoft-graph-app-manifest#api-attribute) to `2`. The tokens of version 1.0, which can be the default, have another issuer.
- When a user has logged in, the scopes are in [`scp`](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference), which `access_tokens.py` reads.
- When an application calls your API without a user, there is no `scp`, and its permissions are in `roles`. To accept them, add this name at the end: `AliasChoices("scope", "scp", "roles")`.

## Amazon Cognito

```bash
export AUTH_ISSUER=https://cognito-idp.REGION.amazonaws.com/USER-POOL-ID
export AUTH_AUDIENCE=https://api.example.com  # the address of your API
export AUTH_JWKS_URL=https://cognito-idp.REGION.amazonaws.com/USER-POOL-ID/.well-known/jwks.json
```

An access token of Cognito only has an audience if the client asks for a [resource binding](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-define-resource-servers.html). If your clients do not, check instead which client the token is for, and that it is an access token. In `access_tokens.py`, remove `aud`, its validator and `AUDIENCE`. Then replace `client_id` in `AccessClaims` with these two lines:

```python
client_id: Literal["ID-OF-YOUR-APP-CLIENT"]  # from typing import Literal
token_use: Literal["access"]
```

The scopes of your API start with the identifier of its resource server, such as `https://api.example.com/orders:read`: use this whole name in your routes.

## Keycloak

```bash
export AUTH_ISSUER=https://KEYCLOAK-ADDRESS/realms/YOUR-REALM
export AUTH_AUDIENCE=my-api  # what you write in the Audience mapper
export AUTH_JWKS_URL=https://KEYCLOAK-ADDRESS/realms/YOUR-REALM/protocol/openid-connect/certs
```

Keycloak does not know your API by itself. Add an [*Audience* mapper](https://www.keycloak.org/docs/latest/server_admin/index.html#audience-support) in a client scope, and give this scope to the clients that call your API.

## Google

The access tokens of Google users [are not JWTs](https://docs.cloud.google.com/docs/authentication/token-types), so your API cannot verify them this way.

To log a user in with Google, [verify the ID token](../algorithms.md#the-published-keys-of-an-identity-provider) once, then give your own token to the client: see [your own login service](login-service.md).
