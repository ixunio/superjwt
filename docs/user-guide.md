## Encoding a JWT ⏫

The function `encode()` produces a compact (three-part) signed JWT/JWS.

/// details | See `encode()` parameters
| Function&nbsp;Parameters | Type | Description |
| :--- | :--- | :--- |
| `claims` | `JWTBaseModel` \| `dict` \| `None` | The claims data for the JWT payload. |
| `key` | `Key` \| `bytes` \| `str` | The key to sign the JWT with (a secret key, a private key in PEM format, or a `Key` instance). |
| `algorithm` | `Alg` \| `str` | The signing algorithm (e.g., `Alg.HS256` or `"HS256"`). |
| `headers` | `JOSEHeader` \| `dict` \| `None` | *(optional)* Custom JOSE headers. |
| `detach_payload` | `bool` | *(optional)* If `True`, produces a detached payload JWT. |
| `validation` | `type[JWTBaseModel]`<br> &nbsp;&nbsp;\| `ValidationConfig`<br> &nbsp;&nbsp;\| `Validation` | *(optional)* Validation settings for claims. By default, a Pydantic instance is validated against its own model and a `dict` against `JWTClaims`. |
| `headers_validation` | `type[JOSEHeader]`<br> &nbsp;&nbsp;\| `Validation` | *(optional)* Validation settings for headers. By default, a Pydantic instance is validated against its own model and a `dict` against `JOSEHeader`. Not used when `headers` is not given and the key has no `kid`: the default headers are written. |
///

### Examples

/// tab | Basic<br>Example

The `JWTClaims` Pydantic model allows you to create and validate all official registered claims automatically. See [JWTClaims Pydantic model](#jwtclaims).

```python
from superjwt import Alg, JWTClaims, encode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

claims = JWTClaims(iss="my-app", sub="John Doe")
print(repr(claims))
#> JWTClaims(iss='my-app', sub='John Doe', aud=None, iat=None, nbf=None, exp=None, jti=None)

compact: bytes = encode(claims, secret_key, Alg.HS256)
print(compact)
#> b'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
#   .eyJpc3MiOiJteS1hcHAiLCJzdWIiOiJKb2huIERvZSJ9
#   .HwnUqTLFAMzNkMrokd0aI7c-zSJJpSVXMrYIhUyWe4s'

print(inspect(compact).payload)
#> {'iss': 'my-app', 'sub': 'John Doe'}
```

///

/// tab | Data from<br>a `dict`

You can define your claims manually from a Python `dict`.

```python
from superjwt import Alg, encode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

claims_dict = {"iss": "my-app", "sub": "John Doe"}

compact = encode(claims_dict, secret_key, Alg.HS256)  # (1)

print(inspect(compact).payload)
#> {'iss': 'my-app', 'sub': 'John Doe'}
```

1. When encoding from a raw `dict`, the claims are automatically validated against `JWTClaims` to ensure compliance with JWT standards. You can also [disable validation](#disable-validation).


///

/// tab | Invalid Token<br>Example


```python
from superjwt import Alg, JWTClaims, encode
from superjwt.exceptions import ClaimsValidationError

secret_key = "your-secret-key-of-len-32-bytes!"

claims = JWTClaims.model_construct(jti=1234)  # (1)

try:
    encode(claims, secret_key, Alg.HS256)  # --> ❌ fails (2)
except ClaimsValidationError as e:
    print(e)
    #> Claims validation failed
    #> ('jti',) -> validation failed (string_type): Input should be a valid string
```

1. `.model_construct()` creates a Pydantic instance without validating its model. This allows for the creation of an invalid Pydantic instance without raising a `pydantic.ValidationError`.
2. During encoding, if the `claims` object is a Pydantic instance, validation runs automatically based on its own Pydantic model. Since `'jti'` is not a `str`, a `ClaimsValidationError` is raised. To disable validation, see [Disable Validation](#disable-validation).

///

/// tab | With Extra<br>Fields

You can add custom claims as extra fields beyond the registered claims. However, these fields won't be validated unless you define your own Pydantic model. See the [custom model example](#with-a-custompydantic-model).

```python
from superjwt import Alg, JWTClaims, encode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

claims = JWTClaims(
    sub="Alice", jti="jwt-id",
    custom_claim="a string",
    custom_date=1766536919  # (1)
)
compact = encode(claims, secret_key, Alg.HS256)

print(inspect(compact).payload)
#> {'sub': 'Alice', 'jti': 'jwt-id', 'custom_claim': 'a string', 'custom_date': 1766536919}
```

1. Without a custom Pydantic model, you cannot pass a Python `datetime` object and have it automatically serialized as a UNIX timestamp.

/// tip | Extra claims
The `JWTClaims` Pydantic model is configured with `extra="allow"`, which allows adding custom claims without explicit definition. These custom claims will not have validation rules during `encode()` or `decode()`. To include validation, use a custom model that inherits from `JWTClaims`. See [Pydantic Models](#pydantic-models) and [Validation](#validation).
///

///

/// tab | With a Custom<br>Pydantic Model

See [Custom Models](#custom-models) for more information about custom Pydantic models and custom validation.

```python
from datetime import datetime
from pydantic import UUID4, Field
from superjwt import Alg, JWTClaims, JWTDatetimeInt, encode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    sub: int = Field(default=...)  # 'sub' is redefined as a required integer
    user_id: UUID4  # must be UUIDv4
    custom_date: JWTDatetimeInt  # must be a datetime/timestamp

claims = MyJWTClaims(
    sub=1234,
    user_id="d134196e-f27e-4c0b-a7b8-fedca264e51f",
    custom_date=datetime(2025, 12, 31, 23, 59, 59, 987654)  # (1)
)

compact: bytes = encode(claims, secret_key, Alg.HS256)
print(inspect(compact).payload)
#> {'sub': 1234, 'user_id': 'd134196e-f27e-4c0b-a7b8-fedca264e51f', 'custom_date': 1767225599}
```

1. We passed a Python `datetime` to the `JWTDatetimeInt` field `'custom_date'`. It is automatically serialized as a timestamp in the JSON output. See [Datetime Fields](#datetime-fields).

///

### Add Issued At &#8680; `'iat'`

You can automatically add the `'iat'` (Issued At) claim. The value will be set to the current UTC time.

```python
from superjwt import Alg, JWTClaims, encode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

claims = (
    JWTClaims(iss="my-app", sub="John Doe")
    .with_issued_at()
)
print(repr(claims))
#> JWTClaims(iss='my-app', sub='John Doe', aud=None, 
#    iat=datetime.datetime(2026, 1, 8, 2, 9, 15, 603171, tzinfo=datetime.timezone.utc), (1)
#    nbf=None, exp=None, jti=None)

compact: bytes = encode(claims, secret_key, Alg.HS256)
print(inspect(compact).payload)
#> {'iss': 'my-app', 'sub': 'John Doe', 'iat': 1767838155} (2)
```

1. We have added the Issued At claim. In the `JWTClaims` Pydantic instance, the value is stored as a Python `datetime` (UTC). It is automatically serialized as a timestamp in the JSON output.
2. By default, `'iat'` timestamp is serialized to an integer, but this can be changed to a float. See [Datetime Fields](#datetime-fields).

### Set Expiration &#8680; `'exp'`

/// tab | Basic<br>Example

Use `.with_expiration()` to return a new `JWTClaims` instance with the `'exp'` timestamp set. Choose your desired expiration as a duration from the time of creation. It accepts `days`, `hours`, and `minutes` as arguments.

```python
from superjwt import Alg, JWTClaims, encode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

claims = (
    JWTClaims(sub="Jane Doe")
    .with_expiration(minutes=15)
)

compact = encode(claims, secret_key, Alg.HS256)
print(inspect(compact).payload)
#> {'sub': 'Jane Doe', 'exp': 1767045509}  (1)
```

1. By default, `'exp'` timestamp is serialized to an integer, but this can be changed to a float. See [Datetime Fields](#datetime-fields).

///

/// tab | Include `'iat'`<br> as well

Use `.with_expiration()` chained with `.with_issued_at()` to return a new `JWTClaims` instance with both updated `'iat'` and `'exp'` timestamp claims.

```python
from superjwt import Alg, JWTClaims, encode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

claims = (
    JWTClaims(sub="Jane Doe")
    .with_issued_at()
    .with_expiration(minutes=10)
)

compact = encode(claims, secret_key, Alg.HS256)
print(inspect(compact).payload)
#> {'sub': 'Jane Doe', 'iat': 1767044818, 'exp': 1767045418}
```
///

/// tab | Data from<br>a `dict`

You can use a Python `dict` and add the `'exp'` timestamp manually.

```python
from datetime import datetime, timedelta, UTC
from superjwt import Alg, encode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

claims = {"sub": "Jane Doe", "exp": (datetime.now(UTC) + timedelta(minutes=15)).timestamp()}

compact = encode(claims, secret_key, Alg.HS256)
print(inspect(compact).payload)
#> {'sub': 'Jane Doe', 'exp': 1767046329}  # (1)
```

1. Even though we manually passed the `'exp'` claim as a float, the claims are validated against `JWTClaims`. Therefore, `'exp'` is serialized to an integer, but this can be changed to a float. See [Datetime Fields](#datetime-fields).

///

/// details | Date/time objects
`iat`, `exp` and `nbf` represent all date/time information and are serialized as UNIX timestamps in the payload. But in a Pydantic model, they are stored as Python datetime objects! See more in [Datetime Fields](#datetime-fields).
///

---

## Decoding a JWT ⏬

The function `decode()` decodes and verifies a compact (three-part) signed JWT/JWS. It also performs [validation](#validation) on JWT content unless disabled. It returns the claims data as a Pydantic instance from the model that ran the validation (default is [JWTClaims](#jwtclaims)).

/// details | See `decode()` parameters
| &nbsp;Function&nbsp;Parameters&nbsp; | Type | Description |
| :--- | :--- | :--- |
| `compact` | `bytes` \| `str` | The JWT compact token to decode. |
| `key` | `Key` \| `bytes` \| `str` | The key to verify the JWT with (a secret key, a public key in PEM format, or a `Key` instance). |
| `algorithm` | `Alg` \| `str` | The verifying algorithm (e.g., `Alg.HS256` or `"HS256"`). |
| `with_detached_payload` | `bytes` \| `str` \| `dict`<br> &nbsp;&nbsp;\| `JWTBaseModel` \| `None` | *(optional)* The detached payload, if the token was encoded without its payload. See [Detached Payload](#detached-payload). |
| `validation` | `type[JWTBaseModel]`<br> &nbsp;&nbsp;\| `ValidationConfig`<br> &nbsp;&nbsp;\| `Validation` | *(optional)* Validation settings for claims. See [Validation](#validation). |
| `headers_validation` | `type[JOSEHeader]`<br> &nbsp;&nbsp;\| `Validation` | *(optional)* Validation settings for headers. By default, headers are validated against `JOSEHeader`. |
///

/// tip | JWT Signature Verification
When using the `decode()` function, the signature of the token is always verified. If the content of the JWT has been tampered with, or if the key used for decoding is incorrect, verification fails and a `SignatureVerificationError` is raised. See the [example below](#invalid-token--verification-failed).
///

### Examples

/// tab | Basic<br>Example

During decoding, the token is automatically verified, and its claims are validated against the [JWTClaims](#jwtclaims) Pydantic model.

```python
from superjwt import Alg, JWTClaims, decode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

compact = (
    b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    b"eyJpc3MiOiJteS1hcHAiLCJzdWIiOiJKb2huIERvZSJ9."
    b"HwnUqTLFAMzNkMrokd0aI7c-zSJJpSVXMrYIhUyWe4s"
)
print(inspect(compact).payload)  # (1)
#> {'iss': 'my-app', 'sub': 'John Doe'}

decoded: JWTClaims = decode(compact, secret_key, Alg.HS256)  # (2)
print(decoded)
#> iss='my-app' sub='John Doe' aud=None iat=None nbf=None exp=None jti=None

print(decoded.to_dict())
#> {'iss': 'my-app', 'sub': 'John Doe'}

print(decoded.sub)
#> John Doe
```

1.  /// danger | Unverified JWT

    Token inspection DOES NOT verify the signature! Never trust information from an unverified JWT. Only the `decode()` function guarantees integrity.
    ///
2. The token was successfully verified and validated against the `JWTClaims` Pydantic model. Use the `validation` parameter to validate against your own custom models. See [Validation](#validation).

///

/// tab | Invalid Token -<br>Verification Failed
The token may have been tampered with!
```python
from superjwt import Alg, decode, inspect
from superjwt.exceptions import SignatureVerificationError

secret_key = "your-secret-key-of-len-32-bytes!"

compact = (
    b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    b"eyJjYW5fSV90cnVzdF95b3UiOiJubyJ9."
    b"BsUynvYTk4w4_TCS39qAUoovSmS7hJxG4fahZGK9RrY"
)

try:
    decode(compact, secret_key, Alg.HS256)  # --> ❌ fails (1)
except SignatureVerificationError as e:
    print(inspect(compact).payload)
    #> {'can_I_trust_you': 'no'}
    print(e)
    #> Signature verification failed, the token may have been tampered with
```

1. 😱 The token might have been tampered with, or the secret key is incorrect.
///

/// tab | Invalid Token -<br>Validation Failed
When claims validation fails, a `ClaimsValidationError` is raised. This does not change the fact that the token has been verified and is authentic. See [Validation](#validation).
```python
from superjwt import Alg, JWTBaseModel, Validation, decode, inspect
from superjwt.exceptions import ClaimsValidationError

secret_key = "your-secret-key-of-len-32-bytes!"

compact = (
    b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    b"eyJpc3MiOnRydWV9."
    b"PfIcUJHW8m8qRD-Lu4Sj5tCuN1cRGjNAjhxtXzXM6_U"
)
print(inspect(compact).payload)  # (1)
#> {'iss': True}

try:
    decode(compact, secret_key, Alg.HS256)  # --> ❌ fails (2)
except ClaimsValidationError as e:
    print(e)
    #> Claims validation failed
    #> ('iss',) -> validation failed (string_type): Input should be a valid string
    
    decoded: JWTBaseModel = decode(
        compact, secret_key, Alg.HS256, validation=Validation.DISABLE
        )  # --> 🤔 passes (3)
    print(decoded.to_dict())
    #> {'iss': True}

```

1.  /// danger | Unverified JWT

    Token inspection DOES NOT verify the signature! Never trust information from an unverified JWT.
    ///
2. By default, `decode()` validates claims against `JWTClaims`. Since `'iss'` must be a string, validation fails.
3. To decode without validation, explicitly use `Validation.DISABLE`. The JWT is still verified, proving its authenticity. The returned Pydantic instance is a `JWTBaseModel`, a base model with no validation or defined fields. See [Pydantic Models](#pydantic-models).

///

/// tab | Validation -<br>Custom Model
See [Custom Models](#custom-models).

```python
from pydantic import Field
from superjwt import Alg, JWTClaims, decode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    custom_field: int = Field(default=...)

compact = (
    b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    b"eyJzdWIiOiJ1c2VyIiwiY3VzdG9tX2ZpZWxkIjo0Mn0."
    b"m4CHuuAgVICiDVeDcJwTT7Vf0yG3skwzsyp9mroxdw0"
)
print(inspect(compact).payload)  # (1)
#> {'sub': 'user', 'custom_field': 42}

decoded: MyJWTClaims = decode(compact, secret_key, Alg.HS256, validation=MyJWTClaims)
print(decoded.to_dict())
#> {'sub': 'user', 'custom_field': 42}
print(decoded.custom_field)
#> 42
```

1.  /// danger | Unverified JWT

    Token inspection DOES NOT verify the signature! Never trust information from an unverified JWT. Only the `decode()` function guarantees integrity.
    ///

///


/// tab | Validation -<br>Validation Config
See [Validation Config](#validation-config).

```python
from pydantic import Field
from superjwt import Alg, JWTClaims, ValidationConfig, decode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    custom_field: int = Field(default=...)

validation = ValidationConfig(
    model=MyJWTClaims,
    leeway=30.0,  # (1)
)

compact = (
    b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    b"eyJzdWIiOiJ1c2VyIiwiaWF0IjoxNzY3ODQ1OTM4LCJleHAiOjIxOTk3NTY0NzUsImN1c3RvbV9maWVsZCI6NDJ9."
    b"U8qku24iP0PVTfqmU_PqaCTVu62Kz-gf6h9jjVwRt_k"
)
print(inspect(compact).payload)  # (2)
#> {'sub': 'user', 'iat': 1767845938, 'exp': 2199756475, 'custom_field': 42}

decoded: MyJWTClaims = decode(compact, secret_key, Alg.HS256, validation=validation)
print(decoded) # (3)
#> iss=None sub='user' aud=None iat=datetime.datetime(2026, 1, 8, 4, 18, 58, tzinfo=datetime.timezone.utc) nbf=None 
#  exp=datetime.datetime(2039, 9, 16, 3, 27, 55, tzinfo=datetime.timezone.utc) jti=None custom_field=42

print(decoded.to_dict())
#> {'sub': 'user', 'iat': 1767845938, 'exp': 2199756475, 'custom_field': 42}
```

1. By creating a `ValidationConfig` instance to be passed to `validation` parameter, you can change other behaviors like the leeway when decoding `'iat'`, `'exp'`, `'nbf'` claims.
2.  /// danger | Unverified JWT

    Token inspection DOES NOT verify the signature! Never trust information from an unverified JWT. Only the `decode()` function guarantees integrity.
    ///
3. The `'iat'` and `'exp'` claims are stored as a Python `datetime` object. See [Datetime Fields](#datetime-fields).

///

### Token Expired

A token that has expired (i.e., its `'exp'` value is in the past) will raise a `TokenExpiredError` during validation.

/// details | Code Example
    type: example

```python
from datetime import datetime, timedelta, UTC
from superjwt import Alg, JWTClaims, Validation, decode, encode
from superjwt.exceptions import TokenExpiredError


secret_key = "your-secret-key-of-len-32-bytes!"

# create a fake expired compact token
compact = encode(
    JWTClaims.model_construct(exp=datetime.now(UTC) - timedelta(days=1)),  # (1),
    secret_key,
    Alg.HS256,
    validation=Validation.DISABLE
)

# decode token
try:
    decode(compact, secret_key, Alg.HS256)  # --> ❌ fails (2)
    #> TokenExpiredError: Token has expired
except TokenExpiredError:
    decoded = decode(
        compact, secret_key, Alg.HS256, validation=Validation.DISABLE
        )  # --> 🤔 passes (3)
    print(decoded.exp)
    #> 1766960212
```

1. `.model_construct()` creates a Pydantic instance without running validation.
2. Since `'exp'` is in the past, the token fails `JWTClaims` validation.
3. If we decode without claims validation, the token is returned (it was successfully verified), regardless of its content.

///

/// details | OAuth2.0 and short-lived tokens
In a production environment using OAuth2.0, a logged-in user (the client) typically receives a short-lived "Access Token" (e.g., 15 minutes). Instead of requiring a login every 15 minutes, the server can issue a new Access Token for the user.
///


### Inspecting Tokens

For debugging purposes, you can inspect a token without verifying its signature:

```python
from superjwt import JWSToken, inspect

compact = (
    b"eyJhbGciOiJOb05lIiwidHlwIjoiSldUIn0"
    b"."
    b"eyJjYW5fSV90cnVzdF95b3UiOiJubyJ9"
    b"."
    b"BsUynvYTk4w4_TCS39qAUoovSmS7hJxG4fahZGK9RrY"
)

token: JWSToken = inspect(compact)

print(token.payload)
#> {'can_I_trust_you': 'no'}

print(token.headers)
#> {'alg': 'NoNe', 'typ': 'JWT'}
```

/// danger | Unsafe operation
The `inspect()` function does **NOT** verify the JWT content. This means the token could be tampered with or forged.

**NEVER** rely on `inspect()` in production or for security-critical operations. Use it only for debugging and development.
///

---

## Pydantic Models ♦️

SuperJWT uses Pydantic for automatic validation and serialization of JWT claims and headers. You can use ready-made Pydantic models or create your own by inheriting from the following base models.

<h3><code style="font-size:1.1em">JWTBaseModel</code></h3>

The base Pydantic model for SuperJWT, which inherits from `pydantic.BaseModel`. All models of claims and headers derive from `JWTBaseModel`. It includes the following features:

- **Extra Fields**<br>
    By default, extra fields are allowed, even if not explicitly defined.
- **Serialization**<br>
    The `.to_dict()` method serializes non-empty fields into a Python `dict`, with the names of the fields. The `.to_json()` method gives the JSON text that `encode()` signs, where a field with an `alias` has the name of its alias.
- **Time Spoofing**<br>
    The `.spoof_time()` method sets a value for the "present time". See also [Validation Config](#validation-config).
- **Auto-Revalidation**<br>
    Automatically revalidates Pydantic instances (equivalent to `revalidate_instances="always"`).

### <code style="font-size:1.1em">JOSEHeader</code>

Inherits from `JWTBaseModel` and defines a compliant set of protected headers (JOSE Header).

Properties:

- **Protected Header Values**<br>
    Defines a mandatory `alg` field and other optional fields such as `'typ'='JWT'`, `'kid'`, and `'crit'`.
- **Default Headers Model for Validation**<br>
    Headers are validated against this model when `headers_validation` is not set in `decode()`.
- **Critical Headers**<br>
    A token can list in `'crit'` the headers that its reader must understand. SuperJWT refuses the token unless your own headers model declares them.

- **No Support for `b64=false`**

### <code style="font-size:1.1em">JWTClaims</code>

Inherits from `JWTBaseModel` and defines a compliant JWT claims set, with all the standard [registered claims](jwt/content.md#registered-claims).

Properties:

- **Compliance with RFC 7519**<br>
    A compliant Pydantic model for standard JWT payloads. Defines all standard registered claims with proper Python types.

    /// details | List of registered claims
    - `'iss'`, optional `str`
    - `'sub'`, optional `str`
    - `'aud'`, optional `str` or `list[str]`
    - `'iat'`, optional `JWTDatetimeInt`
    - `'nbf'`, optional `JWTDatetimeInt`
    - `'exp'`, optional `JWTDatetimeInt`
    - `'jti'`, optional `str`
    ///

    /// details | Code Examples
        type: example
    
    /// tab | Example #1
    ```python
    from pydantic import ValidationError
    from superjwt import JWTClaims

    try:
        JWTClaims(sub=1234, user_id=1234)
        #> ValidationError: 1 validation error for JWTClaims
        #> sub
        #>   Input should be a valid string [type=string_type]
    except ValidationError:
        claims = JWTClaims(sub="1234", user_id=1234)
        print(claims.to_dict())
        #> {'sub': '1234', 'user_id': 1234}
    ```
    ///
    /// tab | Example #2
    ```python
    from pydantic import ValidationError
    from superjwt import JWTClaims

    claims = {"iss": 123, "sub": "user_123", "custom_claim": "hello"}

    try:
        JWTClaims(**claims)
        #> ValidationError: 1 validation error for JWTClaims
        #> iss
        #>   Input should be a valid string [type=string_type]
    except ValidationError:
        claims = JWTClaims.model_construct(**claims)  # do not validate model
        print(claims.to_dict())
        #> {'iss': 123, 'sub': 'user_123', 'custom_claim': 'hello'}
    ```
    ///
    ///

- **Default Claims Model for Validation**<br>
    Claims are validated against this model when `validation` parameter is not set in `decode()`.
- **Time Integrity Checks**<br>
    Ensures the following conditions are met for `'iat'`, `'nbf'`, and `'exp'`:
    - `'iat'` < *now* (can be disabled with `allow_future_iat`, see [Validation Config](#validation-config))
    - `'nbf'` < *now*
    - `'exp'` > *now*
    - `'nbf'` < `'exp'`
    - `'nbf'` >= `'iat'`, only when encoding: a token that you receive can have an earlier `'nbf'`
- **Token Time Validity**<br>
    Raises `TokenExpiredError` if the token has expired (given `'exp'` claim timestamp) or `TokenNotYetValidError` if it is not yet valid (given `'nbf'` claim timestamp during decoding only).
- **Time Leeway**<br>
    Allows leeway (default: 5 seconds) to account for clock skew. Can be configured in a [Validation Config](#validation-config), or with the methods `.set_leeway()` and `.allow_future_iat()` of the claims that you encode.
- **Time Claim Methods**<br>
    Shortcut methods like `.with_issued_at()` and `.with_expiration()`.

---

## Validation ☑️

In SuperJWT, **validation** refers to the process of ensuring that the JWT data—both headers and claims—complies with a predefined structure and set of rules. While **verification** checks the integrity and authenticity of the token (proving it hasn't been tampered with), **validation** ensures that the information contained within the token meets your application's requirements, such as required fields, specific data types, or value constraints, typically through the use of Pydantic models.

There are several ways to validate your custom JWT data:

- By using Pydantic directly before encoding or after decoding.
- When using `decode()`, claims are validated against `JWTClaims` by default. You can specify a custom model via the `validation` parameter or use a [ValidationConfig](#validation-config).
- When using `encode()`, claims in a raw `dict` are validated against `JWTClaims` by default, and claims in a Pydantic instance against its own model.

/// tab | Decoding Process
During decoding, claims validation happens **after** the JWT is verified. Validation can be [disabled](#disable-validation).

```mermaid
graph LR
    HV["`**Headers Validation**
    *(HeadersValidationError)*`"] --> S["`🔏 **Signature Verification**
    *(SignatureVerificationError)*`"]
    S --> CV["`✔️ **Claims Validation**
    *(ClaimsValidationError)*`"]
```
///

/// tab | Encoding Process
During encoding, claims validation happens **before** the JWT is signed. Validation can be [disabled](#disable-validation).

```mermaid
graph LR
    CV["`**Claims Validation** ✔️
    *(ClaimsValidationError)*`"] --> HV["`**Headers Validation**
    *(HeadersValidationError)*`"]
    HV --> S["`**JWT Signature** 🔏`"]
```

///

### Custom Models

You can create custom Pydantic models by extending `JWTClaims` to define your own fields and validation rules. For custom headers, inherit from `JOSEHeader`. See [Pydantic Models](#pydantic-models).

/// warning | A model cannot turn a check off by mistake
Some models would accept an expired token without a sign, or sign something else than what you gave. A `TypeError` says what to change when a model:

- renames `'exp'`, `'nbf'` or `'iat'` with an alias, or the `'alg'` or `'crit'` header;
- gives two fields the same name in a token;
- declares one of these dates as a `datetime`: use `JWTDatetimeInt` or `JWTDatetimeFloat`, see [Datetime Fields](#datetime-fields);
- declares one of these dates without inheriting from `JWTClaims`, the only model that checks them: `JWTBaseModel` is for a content without dates;
- has its own `__init__()`: use a validator or a class method instead.
///

/// tab | Custom Claims<br><small>Example #1</small>

<h4>Claims</h4>

```python
from pydantic import UUID4, Field, ValidationError
from superjwt import JWTClaims, JWTDatetimeInt

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    # 'exp' is required
    exp: JWTDatetimeInt  # (1)

    # 'sub' is required and its type is changed to integer
    sub: int = Field(default=...)  # (2)

    # 'user_id' is required and must be a valid UUIDv4 string
    user_id: UUID4

claims = MyJWTClaims.model_construct(
    sub=12345, user_id="not-a-uuidv4"
    ).with_expiration(minutes=15)  # (3)

try:
    claims.revalidate()  # --> ❌ fails
except ValidationError:
    claims.user_id = "d4dc7b96-36cc-4ab5-846e-17e4fc85bf6d"
    claims.revalidate()  # --> ✅ passes

print(claims.to_dict())
#> {'sub': 12345, 'user_id': 'd4dc7b96-36cc-4ab5-846e-17e4fc85bf6d', 'exp': 1767652061}
```

1. This syntax may trigger your type checker (`"exp" overrides a field of the same name but is missing a default value`), see [this](https://github.com/microsoft/pyright/issues/8766) pyright GitHub issue.<br><br>Note that `JWTDatetimeInt` is the standard internal type for date/time data in SuperJWT. Internally, it is stored as a Python `datetime` (UTC) and serialized as a UNIX timestamp integer. See [Datetime Fields](#datetime-fields).

2. This syntax also makes a field required, without the message above. A new type that the field did not accept, as `int` here, still needs a `# type: ignore[assignment]` for mypy.

3. `.model_construct()` creates a Pydantic instance without running validation.

///

/// tab | Custom Claims<br><small>Example #2</small>

<h4>Claims</h4>

```python
from datetime import datetime, UTC
from pydantic import Field
from superjwt import Alg, JWTClaims, JWTDatetimeFloat, decode, encode
from superjwt.exceptions import ClaimsValidationError

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    # 'nbf' is required and serialized to a float timestamp
    nbf: JWTDatetimeFloat = Field(default=...)  # (1)

    # a new required field
    items_id: list[str]

claims = MyJWTClaims.model_construct(
    **{
        "nbf": datetime(2025, 12, 31, 23, 59, 59, 987654, tzinfo=UTC), 
        "items_id": ["banana", "apple", 1]
        }
    )

try:
    encode(claims, secret_key, Alg.HS256)  # --> ❌ fails (2)
except ClaimsValidationError:
    claims.items_id = ["banana", "apple", "orange"]
    compact = encode(claims, secret_key, Alg.HS256)  # --> ✅ passes (3)

decoded = decode(compact, secret_key, Alg.HS256, validation=MyJWTClaims)  # --> ✅ passes
print(decoded.to_dict())
#> {'nbf': 1767225599.987654, 'items_id': ['banana', 'apple', 'orange']} (4)
```

1. Serializes `'nbf'` as a float timestamp.
2. Fails validation because `MyJWTClaims` is used automatically.
3. Once the `items_id` data is corrected, encoding succeeds.
4. `'nbf'` is correctly serialized to a float. See [Datetime Fields](#datetime-fields).

///

/// tab | Custom Headers<br><small>Example #1</small>

<h4>Headers</h4>

```python
from pydantic import ValidationError
from superjwt import Alg, JOSEHeader

secret_key = "your-secret-key-of-len-32-bytes!"

class CustomHeaders(JOSEHeader):
    session_id: str

headers = CustomHeaders(alg=Alg.HS512, session_id="sess-123456")
headers.session_id = 123456
print(headers.to_dict())
#> {'alg': 'HS512', 'typ': 'JWT', 'session_id': 123456}

try:
    headers.revalidate()  # --> ❌ fails (1)
except ValidationError:
    headers.session_id = "sess-123456"
    headers.revalidate()  # --> ✅ passes
```

1. Because `headers` is a `CustomHeaders` Pydantic instance, headers validation runs against its own model. Here, `session_id` is `int` and not `str`, thus failing.

///

/// tab | Custom Headers<br><small>Example #2</small>

<h4>Headers</h4>

```python
from superjwt import Alg, JOSEHeader, encode, inspect
from superjwt.exceptions import HeadersValidationError

secret_key = "your-secret-key-for-HS512-which-needs-at-least-64-bytes-of-length!"

class CustomHeaders(JOSEHeader):
    session_id: str

headers = CustomHeaders(alg=Alg.HS512, session_id="sess-123456")
headers.session_id = 123456
print(headers.to_dict())
#> {'alg': 'HS512', 'typ': 'JWT', 'session_id': 123456}

try:
    encode({}, secret_key, Alg.HS512, headers=headers)  # --> ❌ fails (1)
except HeadersValidationError:
    headers.session_id = "sess-123456"
    compact = encode({}, secret_key, Alg.HS512, headers=headers)  # --> ✅ passes

print(inspect(compact).headers)  # (2)
#> {'alg': 'HS512', 'typ': 'JWT', 'session_id': 'sess-123456'}
```

1. Because `headers` is a Pydantic instance, headers validation runs against its own Pydantic model. Here, `session_id` is `int` and not `str`, thus failing.
2. /// danger | Unverified JWT

    Token inspection DOES NOT verify the signature! Never trust information from an unverified JWT.
    ///

///

### Examples

/// tab | — DECODING —<br><small><em>Default Behavior</em></small>

```python
from pydantic import UUID4
from superjwt import Alg, JWTClaims, decode, inspect
from superjwt.exceptions import ClaimsValidationError

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    # 'user_id' is required and must be a valid UUIDv4 string
    user_id: UUID4

valid_compact = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoiY2U3OGI4MTMtMjQ0YS00YmRmLWEzNmMtYTc5YjkxOWIyOTY4In0.EEfaVozcCntiHpbuuV2WRGKw1UtLQge2GoJ19HTq_dc"
print(inspect(valid_compact).payload)
#> {'user_id': 'ce78b813-244a-4bdf-a36c-a79b919b2968'} ⚡ (1)

invalid_compact = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoibm90LWEtdXVpZC12NCJ9.-DeMZUugR40FDbWBU4nRESczZb5d8UDfuhkTumEeme0"
print(inspect(invalid_compact).payload)
#> {'user_id': 'not-a-uuid-v4'} ⚡ (2)

decoded = decode(invalid_compact, secret_key, Alg.HS256)  # --> 🤔 passes (3)
print(decoded.user_id)
#> not-a-uuid-v4

try:
    decode(invalid_compact, secret_key, Alg.HS256, validation=MyJWTClaims)  # --> ❌ fails (4)
except ClaimsValidationError:
    decoded = decode(
        valid_compact, secret_key, Alg.HS256, validation=MyJWTClaims
        )  # --> ✅ passes

```

1.  /// danger | Unverified JWT

    Token inspection DOES NOT verify the signature! Never trust information from an unverified JWT.
    ///
2. /// danger | Unverified JWT

    Token inspection DOES NOT verify the signature! Never trust information from an unverified JWT.
    ///
3. During decoding, claims are validated against `JWTClaims` by default. `user_id` is not a requirement of `JWTClaims`.
4. The `'user_id'` claim is not valid because the value is not a UUIDv4, as required by `MyJWTClaims`.

///

/// tab | — DECODING —<br><small><em>Pydantic Validation</em></small>

```python
from pydantic import Field, ValidationError
from superjwt import Alg, JWTClaims, JWTDatetimeInt, decode, inspect
from typing import Literal

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    # redefine 'exp' as required
    exp: JWTDatetimeInt = Field(default=...)

    # 'permissions' is required and must be a list of strings among 3 choices
    permissions: list[Literal["user", "dev", "admin"]]

invalid_compact = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJwZXJtaXNzaW9ucyI6WyJkZXYiLCJhbmFseXN0Il0sImV4cCI6MjExMzI2NzI1MH0.ul7aDgO0VQmIKu-7OGpa2qHfXkA6s2XDQuyTA38HDiE"
print(inspect(invalid_compact).payload)
#> {'permissions': ['dev', 'analyst'], 'exp': 2113267250} ⚡ (1)

decoded = decode(invalid_compact, secret_key, Alg.HS256)  # --> 🤔 passes (2)
print(decoded.to_dict())
#> {'exp': 2113267250, 'permissions': ['dev', 'analyst']}

decoded_claims = MyJWTClaims.model_construct(**decoded.to_dict())

try:
    decoded_claims.revalidate()  # --> ❌ fails (3)
except ValidationError:
    print("The token is invalid!")
    #> The token is invalid!
```

1. /// danger | Unverified JWT

    Token inspection DOES NOT verify the signature! Never trust information from an unverified JWT.
    ///
2. Without specifying a custom model, `decode()` validates against `JWTClaims` by default. Since `'permissions'` is not a registered claim, it is just an extra field with no validation rules and decoding is successful.<br><br>Regardless, the JWT signature is always verified during the decoding process proving its authenticity.
3. The `'permissions'` claim is invalid because `'analyst'` is not an allowed value in our custom model.

///

/// tab | — DECODING —<br><small><em>with ValidationConfig</em></small>
Use a `ValidationConfig` to specify both a Pydantic model and additional parameters like leeway.

```python
from pydantic import Field
from superjwt import Alg, JWTClaims, ValidationConfig, decode, encode
from superjwt.exceptions import ClaimsValidationError

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    sub: str = Field(default=...)

strict = ValidationConfig(
    model=MyJWTClaims,
    leeway=1.0,
    allow_future_iat=False,
)

lenient = ValidationConfig(
    model=JWTClaims,
    leeway=30.0,
    allow_future_iat=True,
)

claims = JWTClaims(iss="my-app")
compact = encode(claims, secret_key, Alg.HS256)

try:
    decode(compact, secret_key, Alg.HS256, validation=strict)
except ClaimsValidationError as e:
    print(e)
    #> Claims validation failed
    #> ('sub',) -> validation failed (missing): Field required

decoded = decode(compact, secret_key, Alg.HS256, validation=lenient)
print(decoded.iss)
#> my-app
```
///

/// details | See Encoding Examples
    type: example

/// tab | — ENCODING —<br><small><em>Default Behavior #1</em></small>

When encoding JWT claims from a Pydantic instance, validation against its own model is automatic.

```python
from pydantic import Field
from superjwt import Alg, JWTClaims, encode
from superjwt.exceptions import ClaimsValidationError

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    # redefine existing 'iss' as a required integer
    iss: int = Field(default=...)

    # 'permissions' is required and must be a list of strings
    permissions: list[str]

valid_claims = MyJWTClaims.model_construct(
    **{"permissions": ["user", "admin"], "iss": 1234}
    )  # (1)

try:
    encode(
        valid_claims, secret_key, Alg.HS256, validation=JWTClaims  # --> ❌ fails (2)
    )
except ClaimsValidationError:
    compact = encode(valid_claims, secret_key, Alg.HS256)  # --> ✅ passes (3)
```

1. `.model_construct()` allows the creation of a Pydantic instance without running validation.
2. By using `JWTClaims` as the validation model, the claims are no longer compliant because `'iss'` is an integer instead of a string.
3. Even though the `validation` parameter is not specified, if the input is a Pydantic instance, it is automatically validated against its own model, here `MyJWTClaims`.

///

/// tab | — ENCODING —<br><small><em>Default Behavior #2</em></small>

When encoding JWT claims from a `dict`, validation runs against `JWTClaims`.

```python
from superjwt import Alg, JWTClaims, encode
from superjwt.exceptions import ClaimsValidationError

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    # 'permissions' is required and must be a list of strings
    permissions: list[str]

invalid_claims = MyJWTClaims.model_construct(**{"permissions": [1, "admin"]})  # (1)

try:
    encode(invalid_claims, secret_key, Alg.HS256)  # ❌ fails (2)
except ClaimsValidationError:
    compact = encode(
        {"permissions": [1, "admin"]}, secret_key, Alg.HS256  # --> 🤔 passes (3)
    )
```

1. `.model_construct()` creates a Pydantic instance without running validation.
2. Even without `validation` parameter specified, Pydantic instances are automatically validated against their own model, here `MyJWTClaims`.
3. During encoding, if claims are passed as a raw `dict`, claims validation runs by default against `JWTClaims`. The `permissions` extra field is allowed and has no validation rule, so the encoding is successful.

///

/// tab | — ENCODING —<br><small><em>Pydantic Validation</em></small>

You can manually validate your claims before encoding your JWT.

```python
from pydantic import UUID4, Field, ValidationError
from superjwt import Alg, JWTClaims, JWTDatetimeFloat, encode

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    # 'exp' is required (and will be serialized to float)
    exp: JWTDatetimeFloat = Field(default=...)

    # 'user_id' is required and must be a valid UUIDv4 string
    user_id: UUID4

try:
    claims = MyJWTClaims.model_construct(**{"user_id": "not-a-uuid-v4"})
    claims = claims.with_expiration(minutes=15)
    claims.revalidate()  # --> ❌ fails (1)
except ValidationError:
    claims = MyJWTClaims.model_construct(
        **{"user_id":"ce78b813-244a-4bdf-a36c-a79b919b2968"}
    )
    claims = claims.with_expiration(minutes=15)
    claims.revalidate()  # --> ✅ passes

compact = encode(claims, secret_key, Alg.HS256)
```

1. `.revalidate()` is a `JWTBaseModel` method that verifies if the instance passes model validation.

///

///

### Check the Issuer and the Audience

By default, `decode()` accepts a token whatever its `'iss'` (issuer) and `'aud'` (audience) are, because only you know which ones you expect.

This matters as soon as the same key signs tokens for several applications, which is what an identity provider does. A token that was issued for another application has a correct signature: without this check, whoever receives it can use it in yours.

Ask for them in your model:

```python
from typing import Literal

from pydantic import field_validator
from superjwt import Alg, JWTClaims, JWTDatetimeInt, decode, encode
from superjwt.exceptions import ClaimsValidationError

secret_key = "your-secret-key-of-len-32-bytes!"

class AccessToken(JWTClaims):
    iss: Literal["https://auth.example.com"]  # (1)
    aud: str | list[str]  # (2)
    exp: JWTDatetimeInt  # (3)

    @field_validator("aud")
    @classmethod
    def check_audience(cls, aud: str | list[str]) -> str | list[str]:
        audiences = [aud] if isinstance(aud, str) else aud  # (4)
        if "my-api" not in audiences:
            raise ValueError("token is not for this application")
        return aud

other_claims = (
    JWTClaims(iss="https://auth.example.com", aud="another-api")
    .with_expiration(minutes=15)
)
compact = encode(other_claims, secret_key, Alg.HS256)

try:
    decode(compact, secret_key, Alg.HS256, validation=AccessToken)  # --> ❌ fails
except ClaimsValidationError as e:
    print(e)
    #> Claims validation failed
    #> ('aud',) -> validation failed (value_error): Value error, token is not for this application
```

1. Required, with this exact value.
2. Required. An issuer can write a single audience, or a list of them. If yours always writes a single one, `aud: Literal["my-api"]` is enough.
3. Required: a token that never expires is refused.
4. Without this line, `"my-api" in aud` would also accept the text `"not-my-api"`.

### Validators

All the [validators of Pydantic](https://docs.pydantic.dev/latest/concepts/validators/) can be used in a model. A validator can know whether the claims are for a new token or come from a token:

```python
from typing import Self

from pydantic import ValidationInfo, model_validator
from superjwt import Alg, JWTClaims, Operation, decode, encode

secret_key = "your-secret-key-of-len-32-bytes!"

class SessionClaims(JWTClaims):
    @model_validator(mode="after")
    def limit_duration(self, info: ValidationInfo) -> Self:
        operation = (info.context or {}).get("operation")  # (1)
        if operation == Operation.ENCODE and self.exp is None:
            raise ValueError("a new session must expire")
        return self

old_compact = encode({"sub": "user123"}, secret_key, Alg.HS256)
decode(old_compact, secret_key, Alg.HS256, validation=SessionClaims)  # --> ✅ passes
```

1. `Operation.ENCODE` in `encode()`, `Operation.DECODE` in `decode()`, and `None` when you create an instance yourself.

/// note | An instance is checked, then signed as it is
When you give `encode()` a `dict`, it signs what your model makes of it. When you give it an instance of your model, the validators have already run once: they run again to check it, but `encode()` signs the instance itself, which is the text of `.to_json()`. What a validator changes at that moment is not signed.

If your fields have an alias, a validator with `mode="before"` receives the names of the fields when it checks an instance, and the names of the token otherwise. So does a function that chooses among several models (`Discriminator`).
///

/// note | One name to read, another one to write
With `alias`, a field has the same name in the tokens that you read and in the ones that you write. With `validation_alias` or `serialization_alias` alone, it does not: your model will not find this claim in its own tokens.
///

/// note | Strict mode
JSON has no type for a `UUID`, an `Enum` or a `set`, so a model with `strict=True` refuses them in a token. Allow these fields to be read from what JSON has, with `user_id: UUID = Field(strict=False)`.
///

### Disable Validation

You can disable claims validation entirely during encoding or decoding. In this scenario, an expired token will not raise an error. When validation is disabled, `decode()` returns an instance of [JWTBaseModel](#pydantic-models).

```python
from superjwt import Alg, JWTBaseModel, JWTClaims, Validation, decode, encode

secret_key = "your-secret-key-of-len-32-bytes!"

claims = JWTClaims.model_construct(iss=12345)  # 'iss' should be a string
claims_dict = {"iss": 12345}  # 'iss' should be a string

# Encode without validation
compact = encode(claims, secret_key, Alg.HS256, validation=Validation.DISABLE)  # (1)
compact = encode(claims_dict, secret_key, Alg.HS256, validation=Validation.DISABLE)  # (2)

# Decode without validation
decoded: JWTBaseModel = decode(
    compact, secret_key, Alg.HS256, validation=Validation.DISABLE
    )  # (3)
```

1. By default, encoding validates a Pydantic instance against its own model. Use `Validation.DISABLE` to skip validation.
2. By default, encoding validates raw `dict` claims against `JWTClaims`. Use `Validation.DISABLE` to skip validation.
3. By default, decoding validates claims in the JWT against `JWTClaims`. Use `Validation.DISABLE` to skip validation.

/// note
`Validation.DISABLE` is the only way to disable validation: `None` raises a `TypeError`.

Even with validation disabled, the signature is always verified when using `decode()`. To view token content without verification, use the [`inspect()` function](#inspecting-tokens).
///

### Validation Config

The `ValidationConfig` class allows you to configure the validation of claims by injecting a Pydantic model and additional settings.

| Configuration&nbsp;Argument | Type | Default | Description |
|---|---|---|---|
| `model` | `type[JWTBaseModel] | None` | `None` | The Pydantic model to use for validation. `None` is the default one: the own model of a Pydantic instance given to `encode()`, otherwise `JWTClaims`. |
| `leeway` | `float` | `5.0` | How many seconds of difference between two clocks are accepted when `iat`, `nbf`, and `exp` are checked. |
| `allow_future_iat` | `bool` | `False` | If `False`, validation fails if `iat` is in the future. |
| `now` | `datetime | None` | `None` | Another current time, for testing purposes. |

```python
from superjwt import Alg, JWTClaims, ValidationConfig, decode, encode

secret_key = "your-secret-key-of-len-32-bytes!"
compact = encode({"sub": "user123"}, secret_key, Alg.HS256)

validation_config = ValidationConfig(
    model=JWTClaims,
    leeway=60,  # 1 minute
    allow_future_iat=False,
)

decoded = decode(compact, secret_key, Alg.HS256, validation=validation_config)
```

---

## Datetime Fields ⌚

### JWT Datetime Types

In your Pydantic models, fields defined with the type `JWTDatetimeInt` or `JWTDatetimeFloat` represent date/time objects and are serialized as UNIX timestamps. They are stored internally as Python `datetime` and have the following properties:

- Accepts Python `datetime` objects. One without a timezone is in the local time of the machine, as everywhere in Python: use `datetime.now(UTC)`, and never `datetime.utcnow()`, which would move the expiration of a token by several hours.
- Accepts `int` or `float` UNIX timestamps, always in seconds.
- In a token, only accepts a timestamp, and not `null`, as required by [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519#section-2). A text such as `"2026-01-01T00:00:00Z"` is refused.
- Values are converted to `datetime` objects when appropriate.
- Timestamps are either serialized to an `int` (with `JWTDatetimeInt`) or a `float` (with `JWTDatetimeFloat`).

/// note
All date/time registered claims (`'iat'`, `'exp'` and `'nbf'`) are defined as `JWTDatetimeInt` type in `JWTClaims` Pydantic model. They can be redefined as `JWTDatetimeFloat` with a custom model.
///

```python
from datetime import datetime
from pydantic import Field
from superjwt import Alg, JWTClaims, JWTDatetimeInt, JWTDatetimeFloat, encode, inspect

secret_key = "your-secret-key-of-len-32-bytes!"

class MyJWTClaims(JWTClaims):
    exp: JWTDatetimeFloat = Field(default=...)
    custom_time: JWTDatetimeInt

claims = MyJWTClaims.model_construct(
    custom_time=datetime(2025, 12, 31, 23, 59, 59, 987654)
    ).with_expiration(days=1)

compact = encode(claims, secret_key, Alg.HS256)
print(inspect(compact).payload)
#> {'exp': 1768257699.998604, 'custom_time': 1767225599} (1)
```

1. `'exp'` timestamp is serialized to a `float` because it was redefined as `JWTDatetimeFloat`.<br><br>`'custom_time'` timestamp is an `int` because it is defined as `JWTDatetimeInt`.

### Spoof Time

You can override the current time with a custom `datetime` object for testing purposes. All time integrity and validity checks will account for the new spoofed "present time". Spoofing is especially useful to test `'nbf'` claim during decoding.

/// tab | `'nbf'` Decoding Example<br>with Validation Config
```python
from datetime import datetime
from superjwt import Alg, JWTClaims, ValidationConfig, decode, inspect
from superjwt.exceptions import TokenNotYetValidError

secret_key = "your-secret-key-of-len-32-bytes!"

compact = (
    b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    b"eyJzdWIiOiJ1c2VyLTEyMyIsIm5iZiI6MTk4NzY1NDMyMX0."
    b"6GIisgWqqeiIMslavC51QYGWqIrxnKXKVrhIlV7W8XA"
)
print(inspect(compact).payload)
#> {'sub': 'user-123', 'nbf': 1987654321}  --> Not valid before December 26, 2032

validation_spoof_before = ValidationConfig(
    model=JWTClaims, 
    now=datetime(2032, 12, 21)
)

validation_spoof_after = ValidationConfig(
    model=JWTClaims, 
    now=datetime(2032, 12, 29)
)

try:
    decode(
        compact, secret_key, Alg.HS256, validation=validation_spoof_before
    )  # --> ❌ fails (1)
except TokenNotYetValidError as e:
    print(e)
    #> Token is not yet valid
    decoded = decode(
        compact, secret_key, Alg.HS256, validation=validation_spoof_after
    )  # --> ✅ passes (2)
```

1. The "present time" is five days before `'nbf'`, the token is not yet valid.
2. The "present time" is three days after `'nbf'`, the token is valid.

///

/// tab | `'exp'` Encoding Example<br>with a Pydantic instance
```python
from datetime import datetime
from superjwt import Alg, JWTClaims, encode
from superjwt.exceptions import TokenExpiredError

secret_key = "your-secret-key-of-len-32-bytes!"

claims = JWTClaims(sub="user-123").with_expiration(days=7)

# Set current time to a future date
claims.spoof_time(
    datetime(2046, 12, 31, 23, 59, 59)
)

try:
    encode(claims, secret_key, Alg.HS256)
except TokenExpiredError as e:
    print(e)
    #> Token has expired
```
///

---

## Asymmetric Algorithms 🔓

Unlike HMAC algorithms, which use the same key for encoding and decoding, asymmetric algorithms use a private key to sign tokens and a corresponding public key to verify them.

/// tip | Why Use Asymmetric Algorithms?
In this scenario, the private key never needs to be shared, while the public key can be distributed widely to many verifiers. This enables scalable architectures (multiple services can verify tokens without access to private keys), easier key rotation and auditability, and support for robust algorithms (RSA, ECDSA, EdDSA, ML-DSA) suited for cross‑service and third‑party integrations.
<br><br>See [Asymmetric Algorithms](jwt/signing-algorithms.md#asymmetric-algorithms)
///

### Encode With a Private Key

The key is in PEM format, the text that starts with `-----BEGIN PRIVATE KEY-----`.

/// tab | RSA<br>Algorithms
```python
from pathlib import Path

from superjwt import Alg, RSAKey, decode, encode

key = RSAKey.import_key(Path("private-key.pem").read_bytes())

compact = encode({"sub": "user123"}, key, Alg.RS256)

decoded = decode(compact, key, Alg.RS256)  # (1)
```

1. When importing a private key, the public key is derived automatically. You can then use this key instance for both encoding and decoding.
///

/// tab | ECDSA<br>Algorithms
```python
from pathlib import Path

from superjwt import Alg, ECKey, decode, encode

key = ECKey.import_key(Path("private-key.pem").read_bytes())

compact = encode({"sub": "user123"}, key, Alg.ES384)

decoded = decode(compact, key, Alg.ES384)  # (1)
```

1. When importing a private key, the public key is derived automatically. You can then use this key instance for both encoding and decoding.
///

/// tab | EdDSA<br>Algorithms
```python
from pathlib import Path

from superjwt import Alg, OKPKey, decode, encode

key = OKPKey.import_key(Path("private-key.pem").read_bytes())

compact = encode({"sub": "user123"}, key, Alg.Ed448)

decoded = decode(compact, key, Alg.Ed448)  # (1)
```

1. When importing a private key, the public key is derived automatically. You can then use this key instance for both encoding and decoding.
///

/// tab | ML-DSA<br>Algorithms
```python
from pathlib import Path

from superjwt import AKPKey, Alg, decode, encode

key = AKPKey.import_key(Path("private-key.pem").read_bytes())

compact = encode({"sub": "user123"}, key, Alg.ML_DSA_65)

decoded = decode(compact, key, Alg.ML_DSA_65)  # (1)
```

1. When importing a private key, the public key is derived automatically. You can then use this key instance for both encoding and decoding.
///

See [How to generate keys](./algorithms.md#how-to-generate-keys).

### Decode with a Public Key

/// tab | RSA<br>Algorithms
```python
from pathlib import Path

from superjwt import Alg, RSAKey, decode

key = RSAKey.import_public_key(Path("public-key.pem").read_bytes())

decoded = decode(compact, key, Alg.RS256)  # (1)
```

1. A public key can only verify a token, not create one.
///

/// tab | ECDSA<br>Algorithms
```python
from pathlib import Path

from superjwt import Alg, ECKey, decode

key = ECKey.import_public_key(Path("public-key.pem").read_bytes())

decoded = decode(compact, key, Alg.ES384)  # (1)
```

1. A public key can only verify a token, not create one.
///

/// tab | EdDSA<br>Algorithms
```python
from pathlib import Path

from superjwt import Alg, OKPKey, decode

key = OKPKey.import_public_key(Path("public-key.pem").read_bytes())

decoded = decode(compact, key, Alg.Ed448)  # (1)
```

1. A public key can only verify a token, not create one.
///

/// tab | ML-DSA<br>Algorithms
```python
from pathlib import Path

from superjwt import AKPKey, Alg, decode

key = AKPKey.import_public_key(Path("public-key.pem").read_bytes())

decoded = decode(compact, key, Alg.ML_DSA_65)  # (1)
```

1. A public key can only verify a token, not create one.
///

---

## Detached Payload 🕊️

You can make a JWT with a *detached* payload, meaning the claims are not embedded in the compact token. This is useful when the payload is sent in another way, or when it is too large for HTTP headers.

```python
from superjwt import Alg, JWTClaims, decode, encode

secret_key = "your-secret-key-of-len-32-bytes!"
claims = JWTClaims(sub="user123", iss="myapp").with_expiration(minutes=30)

payload = claims.to_json()  # (1)
print(payload)
#> {"iss":"myapp","sub":"user123","exp":1767715523}

compact = encode(claims, secret_key, Alg.HS256, detach_payload=True)
print(compact)
#> b'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
#   .. (2)
#   wNZgGwkVGw_Rble80j2J6a9IylXa5jgq4EO33XiEa4g'

decoded = decode(
    compact,
    secret_key,
    Alg.HS256,
    with_detached_payload=payload,  # (3)
)
print(decoded.to_dict())
#> {'iss': 'myapp', 'sub': 'user123', 'exp': 1767715523}
```

1. The exact text that is signed. This is what you send separately.
2. Note that the encoded payload is empty!
3. The claims payload was transferred separately and is needed to perform the JWT verification. The signature covers the headers and the claims, both encoded in Base64URL and joined by a dot.

/// warning | Give the payload exactly as you received it
The signature covers the text of the payload, so one more space or another order of the names makes the token invalid. Give `decode()` the `bytes` or the `str` that you received, before any JSON parsing.

A `dict` or a Pydantic instance is accepted too. It is written as JSON without spaces, and must give the same text as the one that was signed. This is all that it is used for: the claims are validated as those of any token, with the `validation` parameter. The names of a `dict` must be in the order that was signed: `encode()` writes the claims of its model first (`iss`, `sub`, `aud`, `iat`, `nbf`, `exp`, `jti`), then the other ones.

Then only use the claims returned by `decode()`.
///

---

## Token Size Limits 📏

SuperJWT enforces a maximum token size to prevent abuse and ensure performance. By default, tokens are limited to 16 KB (16,384 bytes). You can adjust this limit using the `set_max_token_bytes()` function.

```python
from superjwt import Alg, decode, encode, set_max_token_bytes
from superjwt.exceptions import SizeExceededError

secret_key = "your-secret-key-of-len-32-bytes!"

claims = {"data": "!" * 11_500}  # will create a compact of ~< 16 KB
claims_big = {"data": "𒃲" * 23_900}  # will create a compact of ~< 128 KB

compact = encode(claims, secret_key, Alg.HS256)
print(len(compact))
#> 15429
try:
    encode(claims_big, secret_key, Alg.HS256)
except SizeExceededError as e:
    print(e)
    #> Token size (127563 bytes) exceeds maximum of 16384 bytes

set_max_token_bytes(128 * 1024)  # 128 KB
compact_big = encode(claims_big, secret_key, Alg.HS256)

set_max_token_bytes(16 * 1024)  # 16 KB
decode(compact, secret_key, Alg.HS256)
try:
    decode(compact_big, secret_key, Alg.HS256)
except SizeExceededError as e:
    print(e)
    #> Token size (127563 bytes) exceeds maximum of 16384 bytes
```

/// warning
Setting a very high limit may impact performance and security. Consider the constraints of your environment, such as HTTP header size limits.
///