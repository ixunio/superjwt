<div align="center">
<picture>
<img alt="SuperJWT" src="https://raw.githubusercontent.com/ixunio/superjwt/main/docs/assets/logo-full-superjwt.png">
</picture>
<br />
<em>
A modern implementation of JSON Web Token (JWT) for Python.
<br />
With powerful Pydantic validation features.
</em>
<br />
<br />

<a href="https://github.com/ixunio/superjwt/actions?query=event%3Apush+workflow%3ACI+branch%3Amain++"><img alt="GitHub Actions workflow status on main branch" src="https://img.shields.io/github/actions/workflow/status/ixunio/superjwt/ci.yml?branch=main&logo=github-actions&logoColor=white&label=CI"></a>
<a href="https://github.com/ixunio/superjwt/actions/workflows/ci.yml?query=branch%3Amain"><img alt="Coverage: 100%" src="https://raw.githubusercontent.com/ixunio/superjwt/main/docs/assets/coverage.svg"></a>
</div>
<div align="center">
<a href="https://pypi.org/project/superjwt/#history"><img alt="PyPI - Version" src="https://img.shields.io/pypi/v/superjwt?color=blue"></a>
<a href="https://pypi.org/project/superjwt/#history"><img alt="Supported Python versions" src="https://img.shields.io/pypi/pyversions/superjwt.svg?logo=python&logoColor=white"></a>

<br />
<br />

🔗 <a href="https://ixunio.github.io/superjwt/latest/"><strong>Documentation</strong></a>
<br>
🔗 <a href="https://jwt.how"><strong>JWT Playground</strong></a>
</div>

## Overview & Installation

SuperJWT is a minimalist JWT library for Python 3.11+ that combines the simplicity of JWT encoding/decoding with the power of [Pydantic](https://docs.pydantic.dev/latest/) validation. It signs and verifies tokens (JWS) with HMAC and asymmetric algorithms (RSA, ECDSA, EdDSA, and ML-DSA, which resists quantum computers), checks their dates, reads and publishes keys (JWK and JWKS), and supports detached payloads, integer or float timestamps, and another current time for your tests.

**Key Features:**

- 🔐 **Secure by default** - You always give the algorithm, weak keys are refused, and nothing is read from the claims before the signature is verified.
- 🪶 **Minimalist** - Clean, modern code with two dependencies: Pydantic and `cryptography`.
- 🔑 **Key rotation** - Several keys chosen by their `kid`, and JWKS support.
- ✔️ **Claims validation** - Say what a token must contain with a Pydantic model.
- 🏷️ **Fully typed** - `decode()` returns an instance of your own model, so your IDE knows its claims.

**Install via pip:**

```bash
pip install superjwt
```

---

## Usage

### Basic Usage 🐣

Encode your claims from a `dict`. When a token is decoded, its signature is verified, then its claims are validated with a Pydantic model of the standard claims.

```python
from superjwt import Alg, JWTClaims, decode, encode

secret_key = "your-secret-key-of-len-32-bytes!"

compact: bytes = encode({"iss": "my-app", "sub": "John Doe"}, secret_key, Alg.HS256)
print(compact)
#> b'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
#   .eyJpc3MiOiJteS1hcHAiLCJzdWIiOiJKb2huIERvZSJ9
#   .HwnUqTLFAMzNkMrokd0aI7c-zSJJpSVXMrYIhUyWe4s'

decoded: JWTClaims = decode(compact, secret_key, Alg.HS256)
print(decoded.to_dict())
#> {'iss': 'my-app', 'sub': 'John Doe'}
print(decoded.sub)
#> John Doe
```

Or make your claims with the model, and add `'iat'` (Issued At) and `'exp'` (Expiration):

```python
from superjwt import Alg, JWTClaims, decode, encode

secret_key = "your-secret-key-of-len-32-bytes!"

claims = (
    JWTClaims(iss="my-app", sub="John Doe")
    .with_issued_at()
    .with_expiration(minutes=15)
)
compact = encode(claims, secret_key, Alg.HS256)

decoded = decode(compact, secret_key, Alg.HS256)
print(decoded.to_dict())
#> {'iss': 'my-app', 'sub': 'John Doe', 'iat': 1767027483, 'exp': 1767028383}
print(decoded.exp)
#> 2025-12-29 17:13:03+00:00
```

### Your Own Claims ✔️

Inherit from `JWTClaims` to say what a token must contain. Here, a token is refused if it never expires, or if it was issued by someone else or for another application:

```python
from typing import Literal

from pydantic import UUID4
from superjwt import Alg, JWTClaims, JWTDatetimeInt, decode, encode
from superjwt.exceptions import InvalidTokenError

secret_key = "your-secret-key-of-len-32-bytes!"

class AccessToken(JWTClaims):
    iss: Literal["my-auth-server"]
    aud: Literal["my-api"]
    exp: JWTDatetimeInt
    user_id: UUID4

claims = {
    "iss": "my-auth-server",
    "aud": "my-api",
    "exp": 4102444800,
    "user_id": "b2a4c791-2cf4-4e41-9a20-8532129ff47c",
}
compact = encode(claims, secret_key, Alg.HS256)
decoded = decode(compact, secret_key, Alg.HS256, validation=AccessToken)
print(decoded.user_id)  # your IDE knows that it is a UUID
#> b2a4c791-2cf4-4e41-9a20-8532129ff47c

for_another_api = encode({**claims, "aud": "another-api"}, secret_key, Alg.HS256)
try:
    decode(for_another_api, secret_key, Alg.HS256, validation=AccessToken)
except InvalidTokenError as e:
    print(e)
    #> Claims validation failed
    #> ('aud',) -> validation failed (literal_error): Input should be 'my-api'
```

By default, the issuer and the audience of a token are not checked, because only you know which ones you expect.

### Asymmetric Keys and Key Rotation 🔑

Sign with a private key, and give the public key to whoever verifies your tokens. With a set of keys, each token names its key, so you can replace a key without refusing the tokens that are still valid:

```python
from superjwt import Alg, ECKey, KeySet, decode_with_key_set, encode

old_key, new_key = ECKey.generate("P-384"), ECKey.generate("P-384")
old_key.kid, new_key.kid = "2026-11", "2026-12"

compact = encode({"sub": "John Doe"}, new_key, Alg.ES384)

# the document to publish: the public keys, in the standard format (JWKS)
published = KeySet([new_key, old_key]).to_jwks()

# in the application that verifies the tokens
keys = KeySet.from_jwks(published, algorithms=[Alg.ES384])
print(decode_with_key_set(compact, keys).sub)
#> John Doe
```

To verify the tokens of an identity provider, give the address of its keys. They are downloaded when needed, then renewed:

```python
from superjwt import RemoteKeySet

google_keys = RemoteKeySet("https://www.googleapis.com/oauth2/v3/certs", [Alg.RS256])
```

Use this set with `decode_with_key_set()`, and with a model that checks the issuer and the audience.

### Token Inspection 🔎

`inspect()` shows what a token contains, to debug.

> ⚠️ **It does not verify the token.** Never trust its content before `decode()` has verified it.

```python
from superjwt import inspect

token = inspect(
    "eyJhbGciOiJOb05lIiwidHlwIjoiSldUIn0"
    ".eyJjYW5fSV90cnVzdF95b3UiOiJubyJ9"
    ".BsUynvYTk4w4_TCS39qAUoovSmS7hJxG4fahZGK9RrY"
)
print(token.headers)
#> {'alg': 'NoNe', 'typ': 'JWT'}
print(token.payload)
#> {'can_I_trust_you': 'no'}
```

### FastAPI, Flask, Django and Others 🧩

Protect the routes of your application, step by step and with complete files to copy: [FastAPI](https://ixunio.github.io/superjwt/latest/integrations/fastapi/), [Flask](https://ixunio.github.io/superjwt/latest/integrations/flask/), [Django](https://ixunio.github.io/superjwt/latest/integrations/django/), [Django REST framework](https://ixunio.github.io/superjwt/latest/integrations/django-rest-framework/), [Starlette](https://ixunio.github.io/superjwt/latest/integrations/starlette/), [aiohttp](https://ixunio.github.io/superjwt/latest/integrations/aiohttp/), [Werkzeug](https://ixunio.github.io/superjwt/latest/integrations/werkzeug/) and [MCP servers](https://ixunio.github.io/superjwt/latest/integrations/mcp/).

The tokens can come from your application or from an [identity provider](https://ixunio.github.io/superjwt/latest/integrations/providers/), such as Auth0, Okta, Microsoft Entra ID, Amazon Cognito or Keycloak.

➡️ See the [full documentation](https://ixunio.github.io/superjwt/latest/).

## Contributing

Questions, bug reports and pull requests are welcome: see [CONTRIBUTING.md](https://github.com/ixunio/superjwt/blob/main/CONTRIBUTING.md). To report a security issue, see [SECURITY.md](https://github.com/ixunio/superjwt/blob/main/SECURITY.md).
