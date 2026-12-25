## Verify the Tokens of a Provider

All the production examples use this file. It needs no other package than SuperJWT. Copy it in your application:

/// details | `access_tokens.py`
    type: example
    open: true

```python
--8<-- "access_tokens.py"
```

///

Give it the settings of your provider, for instance:

```bash
export AUTH_ISSUER=https://login.example.com/
export AUTH_AUDIENCE=https://api.example.com
export AUTH_JWKS_URL=https://login.example.com/.well-known/jwks.json
export AUTH_ALGORITHMS=RS256
```

### What It Checks

- **The signature**, with the published keys of the provider. The algorithm is the one of the key and must be in `AUTH_ALGORITHMS`: the token does not choose it.
- **The issuer**, which must be exactly `AUTH_ISSUER`, up to the last `/`.
- **The audience**, which must be your application. The same keys sign the tokens of other applications: without this check, a token made for one of them also opens yours.
- **The expiration**, which is required.
- **The scope**, which each route asks for. It also refuses ID tokens, which say who the user is but do not give access to an API: they have no scope.

### How It Keeps the Keys

- It downloads the keys at the first request, then every 10 minutes. One request does it while the others use the keys that they have.
- When a token names an unknown key, it downloads the keys again, because the provider may have a new one. It does so at most once a minute: anyone can send a token with an unknown key.
- When the provider does not answer, it uses the keys that it has for one day. Without any key, the answer is `503`: the token may be good, so the client must not throw it away.

The keys are public: each process of your server has its own copy, and they need no shared cache.

### Settings of Your Provider

Open `<issuer>/.well-known/openid-configuration` in a browser: `issuer` and `jwks_uri` are there, to copy as they are. **Never read them from a token.** These points depend on the provider:

| Provider | Audience | Scope |
| --- | --- | --- |
| [Auth0](https://auth0.com/docs/secure/tokens/access-tokens/get-access-tokens) | The *Identifier* of your API. The client must ask for it with the `audience` parameter, otherwise its token is not a JWT | `scope`. With role-based access control, the permissions can be in another claim, `permissions` |
| [Okta](https://developer.okta.com/docs/concepts/auth-servers/) | The audience of your custom authorization server. The tokens of the *org* server are not for your API | `scp`, a list |
| [Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference) | The client ID of your API, with tokens of version 2.0 | `scp` for a user. For an application without a user, `roles`, a list |
| [Amazon Cognito](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-access-token.html) | None by default. Replace this check: `client_id` must be the one of your client, and `token_use` must be `access` | `scope` |
| [Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html#audience-support) | The one that you add with an *Audience* mapper, in a client scope | `scope` |
| [Google](https://docs.cloud.google.com/docs/authentication/token-types) | The access tokens of its users are not JWTs. Use its [ID token](../algorithms.md#the-published-keys-of-an-identity-provider) to log the user in, then [sign your own tokens](#sign-your-own-tokens) | - |

`access_tokens.py` reads `scope` and `scp`, as a text or as a list. For another claim, such as `roles` or `permissions`, add its name in `AliasChoices`.

/// warning
Do not remove a check to make a token pass. Look at the token with [`inspect()`](../user-guide.md#inspecting-tokens), and change the settings of the provider, or your own.
///

## Sign Your Own Tokens

Without an identity provider, you can have your own login service. It has the private key, and the other applications download the public key from it, with the same `access_tokens.py`:

```python title="sign_tokens.py"
--8<-- "sign_tokens.py"
```

Call `make_access_token()` when a user has logged in, and return `get_jwks()` as JSON on the public route that is your `AUTH_JWKS_URL`. In the applications that verify the tokens, set `AUTH_ALGORITHMS=ES384`.

Make the private key once, and store it as your other secrets:

```bash
openssl ecparam -name secp384r1 -genkey -noout -out signing-key.pem
export SIGNING_KEY_FILE=signing-key.pem
```

### Replace the Key

1. Make a new key, and extract its public part with `openssl pkey -in new-key.pem -pubout -out new-key.pub.pem`.
2. Publish it: add `new-key.pub.pem` to `OTHER_PUBLIC_KEY_FILES`. Then wait for 10 minutes, so that every application has it.
3. Sign with it: put `new-key.pem` in `SIGNING_KEY_FILE`, and the public part of the former key in `OTHER_PUBLIC_KEY_FILES`.
4. When the last token of the former key has expired, here after 15 minutes, remove this key.

If a private key is stolen, do not wait: replace it, and do not publish its public part any more. The applications refuse its tokens after 10 minutes, or at once if you restart them.

### Keep the User Logged In

An access token cannot be taken back before it expires, so it must be short: 15 minutes here. To get the next one without a new login, give the client a **refresh token**. It does not need to be a JWT, because only your login service reads it:

- Make it with `secrets.token_urlsafe(32)`, and only store its SHA-256 hash, with the user and an expiration date.
- When the client sends it, give a new access token and a new refresh token, and mark the former one as used.
- If a refresh token that was already used comes back, someone has stolen it: delete all the refresh tokens of this login.
- Delete them too when the user logs out, or changes the password.

## In a Cookie or in a Header?

The examples read the `Authorization` header. The code of your client must add it, so another website cannot make the browser of a user send it.

If you put the token in a cookie instead, for a website, set `HttpOnly`, `Secure` and `SameSite=Lax`, and add a protection against [CSRF](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html), such as the one of your framework: the browser sends a cookie by itself. A cookie also has a [limited size](../jwt/signing-algorithms.md#long-tokens-in-headers-and-cookies).

## Test Your Routes

Do not disable the checks in your tests. Sign real tokens with a key of the tests, and give its public part to `access_tokens.py` in a file. This example uses the client of Flask, and the rest does not depend on the framework:

```python title="test_your_routes.py"
--8<-- "tests/test_your_routes.py"
```
