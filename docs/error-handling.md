SuperJWT has its own exceptions and warnings, all in `superjwt.exceptions`.

## Exceptions

/// tab | Diagram View

```mermaid
graph LR
    SJE["SuperJWTError"] --> ITE["InvalidTokenError"]
    SJE --> IAE["InvalidAlgorithmError"]
    SJE --> IKE["InvalidKeyError"]
    SJE --> KUE["KeysUnavailableError"]
    
    ITE --> SVFE["SignatureVerificationError"]
    ITE --> SEE["SizeExceededError"]
    ITE --> IHE["InvalidHeadersError"]
    ITE --> UKE["UnknownKeyError"]
    ITE --> IPE["InvalidPayloadError"]
    
    IHE --> HVE["HeadersValidationError"]
    IHE --> AME["AlgorithmMismatchError"]
    
    IPE --> CVE["ClaimsValidationError"]
    
    CVE --> TEE["TokenExpiredError"]
    CVE --> TNVE["TokenNotYetValidError"]
    
    IAE --> ANSE["AlgorithmNotSupportedError"]
```
///

/// tab | Tree View

```
SuperJWTError
├──── InvalidTokenError
│     ├──── SignatureVerificationError
│     ├──── SizeExceededError
│     ├──── InvalidHeadersError
│     │     ├──── HeadersValidationError
│     │     └──── AlgorithmMismatchError
│     ├──── UnknownKeyError
│     └── InvalidPayloadError
│         └──── ClaimsValidationError
│               ├──── TokenExpiredError
│               └──── TokenNotYetValidError
├──── InvalidAlgorithmError
│     └──── AlgorithmNotSupportedError
├──── InvalidKeyError
└──── KeysUnavailableError
```
///

### `SuperJWTError`
<small>*inherits from `Exception`*</small>

The base exception of the SuperJWT library. It can be used to catch all SuperJWT errors.

---

### `InvalidTokenError`
<small>*inherits from `SuperJWTError`*</small>

The token must be refused, whatever the reason: its format, its signature or its content. This is the error to catch around `decode()`:

```python
from superjwt import Alg, JWTClaims, decode
from superjwt.exceptions import InvalidTokenError

secret_key = "your-secret-key-of-len-32-bytes!"

def authenticate(compact: str) -> JWTClaims | None:
    try:
        return decode(compact, secret_key, Alg.HS256)
    except InvalidTokenError:
        return None  # answer with "401 Unauthorized"

print(authenticate("invalid-token-format"))
#> None
```

The other errors are not the fault of the token: an [`InvalidKeyError`](#invalidkeyerror) or an [`InvalidAlgorithmError`](#invalidalgorithmerror) comes from your configuration, and a `TypeError` or a `ValueError` from your code.

/// details | Code Example
    type: example

```python
from superjwt import Alg, decode
from superjwt.exceptions import InvalidTokenError

secret_key = "your-secret-key-of-len-32-bytes!"

try:
    decode(b"invalid-token-format", secret_key, Alg.HS256)
except InvalidTokenError as e:
    print(e)
    #> Token must have exactly 3 parts separated by dots
```
///

---

### `SignatureVerificationError`
<small>*inherits from `InvalidTokenError`*</small>

Raised when signature verification fails. This happens when decoding with the wrong key or when the token has been tampered with.

/// details | Code Example
    type: example

/// tab | Token has been tampered with
```python
from superjwt import Alg, JWTClaims, decode, encode
from superjwt.exceptions import SignatureVerificationError

secret_key = "your-secret-key-of-len-32-bytes!"

token_a = encode(JWTClaims(sub="user123"), secret_key, Alg.HS256)
token_b = encode(JWTClaims(sub="user456"), secret_key, Alg.HS256)

# Forge a token
header_a, _payload_a, sig_a = token_a.split(b".")
_header_b, payload_b, _sig_b = token_b.split(b".")
forged = header_a + b"." + payload_b + b"." + sig_a

try:
    decode(forged, secret_key, Alg.HS256)
except SignatureVerificationError as e:
    print(e)
    #> Signature verification failed, the token may have been tampered with
```
///

/// tab | Encoding & decoding with a different key

```python
from superjwt import Alg, JWTClaims, decode, encode
from superjwt.exceptions import SignatureVerificationError

secret_key = "your-secret-key-of-len-32-bytes!"
wrong_key = "a-different-key-also-32-bytes!!!"

claims = JWTClaims(sub="user123")
compact = encode(claims, secret_key, Alg.HS256)

try:
    decode(compact, wrong_key, Alg.HS256)
except SignatureVerificationError as e:
    print(e)
    #> Signature verification failed, the token may have been tampered with
```
///

///

---

### `InvalidHeadersError`
<small>*inherits from `InvalidTokenError`*</small>

Raised when the headers cannot be read or written, or are refused.

/// details | Code Example
    type: example

```python
from superjwt import Alg, decode, encode
from superjwt.exceptions import InvalidHeadersError

secret_key = "your-secret-key-of-len-32-bytes!"

valid_token = encode({"sub": "test"}, secret_key, Alg.HS256)
parts = valid_token.split(b".")
invalid_compact = b".".join([b"!!!invalid-base64!!!", parts[1], parts[2]])

try:
    decode(invalid_compact, secret_key, Alg.HS256)
except InvalidHeadersError as e:
    print(e)
    #> Headers are not valid Base64url
```
///

---

### `HeadersValidationError`
<small>*inherits from `InvalidHeadersError`*</small>

Raised when header data fails Pydantic validation (defaults to `JOSEHeader`).

/// details | Code Example
    type: example

```python
from superjwt import Alg, JOSEHeader, encode
from superjwt.exceptions import HeadersValidationError

secret_key = "your-secret-key-of-len-32-bytes!"

headers = JOSEHeader.model_construct(alg="INVALID_ALG", typ="JWT")

try:
    encode({}, secret_key, Alg.HS256, headers=headers)
except HeadersValidationError as e:
    print(e)
    #> Header validation failed
    #> ('alg',) -> validation failed (value_error): 
    #>   Value error, 'INVALID_ALG' is not a valid algorithm
```
///

---

### `AlgorithmMismatchError`
<small>*inherits from `InvalidHeadersError`*</small>

Raised when the algorithm in the JWT header doesn't match the expected algorithm during encoding or decoding.

/// details | Code Example
    type: example

```python
from superjwt import Alg, Validation, decode, inspect
from superjwt.exceptions import AlgorithmMismatchError

secret_key = "your-secret-key-of-len-32-bytes!"

compact = (
    "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9"
    "."
    "eyJpc3MiOiJ1c2VyLTEyMyJ9"
    "."
    "Mp0Pcwsz5VECK11Kf2ZZNF_SMKu5CgBeLN9ZOP04kZo"
)
print(inspect(compact).headers["alg"])
#> HS512

try:
    # Decode expecting HS256 but header says HS512
    # even with headers validation disabled, an AlgorithmMismatchError is raised
    decode(compact, secret_key, Alg.HS256, headers_validation=Validation.DISABLE)
except AlgorithmMismatchError as e:
    print(e)
    #> JWS algorithm 'HS512' does not match expected 'HS256'
```
///

---

### `UnknownKeyError`
<small>*inherits from `InvalidTokenError`*</small>

Raised by `decode_with_key_set()` when the `kid` of the token is not in the [key set](algorithms.md#key-sets-and-key-rotation), or when the token has no `kid` and the set has several keys. The name is in the attribute `kid`. It comes from a token that is not verified: anyone can write anything there.

/// details | Code Example
    type: example

```python
from superjwt import Alg, ECKey, KeySet, decode_with_key_set, encode
from superjwt.exceptions import UnknownKeyError

key = ECKey.generate("P-384")
key.kid = "2026-11"
other_key = ECKey.generate("P-384")
other_key.kid = "2026-12"

compact = encode({"sub": "user"}, other_key, Alg.ES384)

try:
    decode_with_key_set(compact, KeySet([key]))
except UnknownKeyError as e:
    print(e)
    #> Token was signed with an unknown key '2026-12'
```
///

---

### `InvalidPayloadError`
<small>*inherits from `InvalidTokenError`*</small>

Raised when the payload is not valid JSON or not a proper mapping (dict). The payload is only read after the signature is verified: a token with a wrong signature raises a [`SignatureVerificationError`](#signatureverificationerror).

/// details | Code Example
    type: example

```python
from superjwt import Alg, decode
from superjwt.exceptions import InvalidPayloadError

secret_key = "your-secret-key-of-len-32-bytes!"

# The signature of this token is correct, but its payload is the text "not-valid-json"
malformed_token = (
    b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    b"."
    b"bm90LXZhbGlkLWpzb24"
    b"."
    b"9xK6GWzWNvp-jK49SfyWxy0eBJBFvFqKgGbqQNwKWmQ"
)

try:
    decode(malformed_token, secret_key, Alg.HS256)
except InvalidPayloadError as e:
    print(e)
    #> Payload is not valid JSON
```
///

---

### `ClaimsValidationError`
<small>*inherits from `InvalidPayloadError`*</small>

Raised when claims data fails Pydantic validation.

The text of the error does not show the values of the claims, since errors often end up in logs and claims can be personal data. It has their names, with the keys of a `dict` inside a claim: do not use personal data as a key. If you need the values, they are in the `validation_errors` attribute, in the format of [Pydantic errors](https://docs.pydantic.dev/latest/errors/errors/).

/// details | Code Example
    type: example

/// tab | Example #1
```python
from superjwt import Alg, JWTClaims, Validation, decode, encode
from superjwt.exceptions import ClaimsValidationError

secret_key = "your-secret-key-of-len-32-bytes!"


invalid_claims = JWTClaims.model_construct(sub="user123", iss=12345)

# ENCODING
try:
    encode(invalid_claims, secret_key, Alg.HS256)
except ClaimsValidationError as e:
    print(e)
    #> Claims validation failed
    #> ('iss',) -> validation failed (string_type): 
    #>   Input should be a valid string

invalid_compact = encode(
    invalid_claims,
    secret_key,
    Alg.HS256,
    validation=Validation.DISABLE
)

# DECODING
try:
    decode(invalid_compact, secret_key, Alg.HS256, validation=JWTClaims)
except ClaimsValidationError as e:
    print(e)
    #> Claims validation failed
    #> ('iss',) -> validation failed (string_type): 
    #>   Input should be a valid string

```
///

/// tab | Example #2
```python
from pydantic import Field
from superjwt import Alg, JWTClaims, Validation, decode, encode
from superjwt.exceptions import ClaimsValidationError

secret_key = "your-secret-key-of-len-32-bytes!"


# Example 2: Custom claims model with required field
class MyClaims(JWTClaims):
    user_id: str = Field(default=...)  # required field

invalid_claims = {"sub": "user123"}

# ENCODING
try:
    encode(invalid_claims, secret_key, Alg.HS256, validation=MyClaims)
except ClaimsValidationError as e:
    print(e)
    #> Claims validation failed
    #> ('user_id',) -> validation failed (missing): Field required

invalid_compact = encode(
    invalid_claims,
    secret_key,
    Alg.HS256,
    validation=Validation.DISABLE
)

# DECODING
try:
    decode(invalid_compact, secret_key, Alg.HS256, validation=MyClaims)
except ClaimsValidationError as e:
    print(e)
    #> Claims validation failed
    #> ('user_id',) -> validation failed (missing): Field required

```
///
///

---

### `TokenExpiredError`
<small>*inherits from `ClaimsValidationError`*</small>

Raised when the token's `'exp'` claim indicates the token has expired.

/// details | Code Example
    type: example

```python
from datetime import datetime, timedelta, UTC
from superjwt import Alg, JWTClaims, Validation, decode, encode
from superjwt.exceptions import TokenExpiredError

secret_key = "your-secret-key-of-len-32-bytes!"

# Create an expired token (exp in the past)
expired_claims = JWTClaims.model_construct(
    sub="user123",
    exp=datetime.now(UTC) - timedelta(hours=1),  # expired 1 hour ago
)

# Encode without validation to create the expired token
compact = encode(
    expired_claims, secret_key, Alg.HS256, validation=Validation.DISABLE
)

try:
    # Decode with validation will check exp claim
    decode(compact, secret_key, Alg.HS256, validation=JWTClaims)
except TokenExpiredError as e:
    print(e)
    #> Token has expired
```
///

---

### `TokenNotYetValidError`
<small>*inherits from `ClaimsValidationError`*</small>

Raised when the token's `'nbf'` (not before) claim indicates the token is not yet valid.

/// details | Code Example
    type: example

```python
from datetime import datetime, timedelta, UTC
from superjwt import Alg, JWTClaims, Validation, decode, encode
from superjwt.exceptions import TokenNotYetValidError

secret_key = "your-secret-key-of-len-32-bytes!"

# Create a token that won't be valid for another day
future_claims = JWTClaims.model_construct(
    sub="user123",
    nbf=datetime.now(UTC) + timedelta(days=1),  # valid starting tomorrow
)

# Encode without validation to create the future token
compact = encode(
    future_claims, secret_key, Alg.HS256, validation=Validation.DISABLE
)

try:
    # Decode with validation will check nbf claim
    decode(compact, secret_key, Alg.HS256, validation=JWTClaims)
except TokenNotYetValidError as e:
    print(e)
    #> Token is not yet valid
```
///

---

### `InvalidAlgorithmError`
<small>*inherits from `SuperJWTError`*</small>

Raised when an invalid algorithm name is provided.

/// details | Code Example
    type: example

```python
from superjwt import Alg
from superjwt.exceptions import InvalidAlgorithmError

try:
    # Try to use an algorithm that doesn't exist
    Alg.get_algorithm("FAKE_ALG")
except InvalidAlgorithmError as e:
    print(e)
    #> Algorithm 'FAKE_ALG' is not a valid JWS algorithm
```
///

---

### `AlgorithmNotSupportedError`
<small>*inherits from `InvalidAlgorithmError`*</small>

Raised for `EdDSA`, an algorithm name that exists in the specification but that the library does not support: [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) replaced it by `Ed25519` and `Ed448`. Also raised when an ML-DSA key is generated with a version of `cryptography` that [does not have it](algorithms.md#algorithm-key-pair-ml-dsa).

/// details | Code Example
    type: example

```python
from superjwt import Alg
from superjwt.exceptions import AlgorithmNotSupportedError

try:
    alg = Alg.EdDSA
    alg.get_instance()
except AlgorithmNotSupportedError as e:
    print(e)
    #> Algorithm 'EdDSA' is not supported: it was replaced by 'Ed25519' and 'Ed448' (RFC 9864)
```
///

---

### `InvalidKeyError`
<small>*inherits from `SuperJWTError`*</small>

Raised when a key is refused: its format is not valid, it does not fit the selected algorithm, or it cannot sign or verify.

/// details | Code Example
    type: example

```python
from superjwt import OctKey
from superjwt.exceptions import InvalidKeyError

# Create a fake PEM-formatted key (asymmetric key format)
pem_key = b"""-----BEGIN RSA PRIVATE KEY-----
MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu
-----END RSA PRIVATE KEY-----"""

try:
    # Try to use a PEM key for HMAC algorithm (symmetric)
    OctKey.import_key(pem_key)
except InvalidKeyError as e:
    print(e)
    #> The specified key is an asymmetric key or x509 certificate
    #>   and must not be used as an HMAC secret
```
///

It is also raised for a key that is missing, empty or too short to be safe: see [Key Sizes](algorithms.md#key-sizes).

### `KeysUnavailableError`
<small>*inherits from `SuperJWTError`*</small>

Raised by `decode_with_key_set()` when a [`RemoteKeySet`](algorithms.md#the-published-keys-of-an-identity-provider) has no key to use, because the publisher does not answer or has no correct key.

It is not an `InvalidTokenError`: the token may be good. In a web application, answer `503` instead of `401`, so that the client keeps its token and tries again later.

/// details | Code Example
    type: example

```python
from superjwt import Alg, RemoteKeySet
from superjwt.exceptions import KeysUnavailableError

# this address does not exist
keys = RemoteKeySet("https://login.invalid/keys.json", [Alg.RS256])

try:
    keys.load()
except KeysUnavailableError as e:
    print(e)
    #> Published keys cannot be downloaded: <urlopen error [Errno -2] Name or service not known>
```
///

---

## Warnings

### `SecurityWarning`
<small>*inherits from `UserWarning`*</small>

Base warning for security concerns.

### `KeyLengthSecurityWarning`
<small>*inherits from `SecurityWarning`*</small>

Given when a key that is too short to be safe is imported with `allow_weak=True`. Without it, such a key raises an [`InvalidKeyError`](#invalidkeyerror).

/// details | Code Example
    type: example

```python
import warnings
from superjwt import OctKey
from superjwt.exceptions import KeyLengthSecurityWarning

# Capture warnings
with warnings.catch_warnings(record=True) as w:
    warnings.simplefilter("always")
    
    # Use a very short key (less than 256 bits / 32 bytes)
    weak_key = "short"  # Only 5 bytes
    OctKey.import_key(weak_key, allow_weak=True)
    
    print(w[-1].category is KeyLengthSecurityWarning)
    #> True
    print(w[-1].message)
    #> HMAC key size is 40 bits. Key size must be >= 256 bits for security
```
///
