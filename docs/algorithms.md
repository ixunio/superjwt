## Supported JWS Algorithms

These are the JWS signature algorithms that can be used to sign and verify a JWT/JWS with SuperJWT:

| `alg`<br>Algorithm | `kty`<br>Key Type | `__class__`<br>Key Class | SuperJWT<br>Support | Reference |
|-------------------------|-------|----------|-----------|-----|
| `HS256`<br><small>HMAC using SHA-256</small> | `oct`<br><small>Octet Sequence</small> | `OctKey`<br><small>symmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.2)<br> |
| `HS384`<br><small>HMAC using SHA-384</small> | `oct`<br><small>Octet Sequence</small> | `OctKey`<br><small>symmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.2) |
| `HS512`<br><small>HMAC using SHA-512</small> | `oct`<br><small>Octet Sequence</small> | `OctKey`<br><small>symmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.2) |
| `RS256`<br><small>RSASSA-PKCS1-v1_5 using SHA-256</small> | `RSA`<br><small>RSA</small> | `RSAKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.3) |
| `RS384`<br><small>RSASSA-PKCS1-v1_5 using SHA-384</small> | `RSA`<br><small>RSA</small> | `RSAKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.3) |
| `RS512`<br><small>RSASSA-PKCS1-v1_5 using SHA-512</small> | `RSA`<br><small>RSA</small> | `RSAKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.3) |
| `PS256`<br><small>RSASSA-PSS using SHA-256 <br>and MGF1 with SHA-256</small> | `RSA`<br><small>RSA</small> | `RSAKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.5) |
| `PS384`<br><small>RSASSA-PSS using SHA-384 <br>and MGF1 with SHA-384</small> | `RSA`<br><small>RSA</small> | `RSAKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.5) |
| `PS512`<br><small>RSASSA-PSS using SHA-512 <br>and MGF1 with SHA-512</small> | `RSA`<br><small>RSA</small> | `RSAKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.5) |
| `ES256`<br><small>ECDSA using secp256r1 curve <br>and SHA-256</small> | `EC`<br><small>Elliptic Curve</small> | `ECKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.4) |
| `ES256K`<br><small>ECDSA using secp256k1 curve <br>and SHA-256</small> | `EC`<br><small>Elliptic Curve</small> | `ECKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 8812](https://datatracker.ietf.org/doc/html/rfc8812) |
| `ES384`<br><small>ECDSA using secp384r1 curve <br>and SHA-384</small> | `EC`<br><small>Elliptic Curve</small> | `ECKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.4) |
| `ES512`<br><small>ECDSA using secp521r1 curve <br>and SHA-512</small> | `EC`<br><small>Elliptic Curve</small> | `ECKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-3.4) |
| `EdDSA`<br><small>EdDSA signature algorithms<br>(deprecated, use Ed25519 or Ed448)</small> | `OKP`<br><small>Octet Key Pair</small> | `OKPKey`<br><small>asymmetric</small> | ![No](https://img.shields.io/badge/-No-red) | [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037)<br><em><small>(deprecated)</small></em> |
| `Ed25519`<br><small>EdDSA using Ed25519 curve</small> | `OKP`<br><small>Octet Key Pair</small> | `OKPKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 9864](https://datatracker.ietf.org/doc/html/rfc9864) |
| `Ed448`<br><small>EdDSA using Ed448 curve</small> | `OKP`<br><small>Octet Key Pair</small> | `OKPKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 9864](https://datatracker.ietf.org/doc/html/rfc9864) |
| `ML-DSA-44`<br><small>ML-DSA, security category 2</small> | `AKP`<br><small>Algorithm Key Pair</small> | `AKPKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 9964](https://datatracker.ietf.org/doc/html/rfc9964) |
| `ML-DSA-65`<br><small>ML-DSA, security category 3</small> | `AKP`<br><small>Algorithm Key Pair</small> | `AKPKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 9964](https://datatracker.ietf.org/doc/html/rfc9964) |
| `ML-DSA-87`<br><small>ML-DSA, security category 5</small> | `AKP`<br><small>Algorithm Key Pair</small> | `AKPKey`<br><small>asymmetric</small> | ![Yes](https://img.shields.io/badge/-Yes-success) | [RFC 9964](https://datatracker.ietf.org/doc/html/rfc9964) |

/// tip | Which algorithm to choose?
TL;DR: use `HS256` for symmetric, and `ES384` for asymmetric, or the faster `Ed448` if every application that verifies your tokens supports it! `ML-DSA-65` resists quantum computers, but its tokens are [long](./jwt/signing-algorithms.md#long-tokens-in-headers-and-cookies).

See [Which Algorithm to Choose](./jwt/signing-algorithms.md#which-algorithm-to-choose)
///

---

## Key Sizes

A key that is too short is refused with an [`InvalidKeyError`](error-handling.md#invalidkeyerror), when it is imported or when it is used:

| Algorithm | Smallest key |
| --------- | ------------ |
| `HS256` | 32 bytes |
| `HS384` | 48 bytes |
| `HS512` | 64 bytes |
| `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` | 2048 bits |

These are the sizes required by [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518). Whoever has a single token can try to guess a short secret on their own computer, then sign any token.

/// details | You cannot replace a short key yet
    type: example

Import it with `allow_weak=True`, which only gives a warning, and replace it as soon as you can:

```python
from superjwt import Alg, OctKey, encode

key = OctKey.import_key("an-old-short-secret", allow_weak=True)
compact = encode({"sub": "user"}, key, Alg.HS256)
```
///

## How to Generate Keys

### Secret Key 🔄
<em>for a **symmetric** algorithm</em>

Uses the same secret key for encoding and decoding a JWT. The secret key is a random byte sequence. Compatible with HMAC signature algorithms: `HS256`, `HS384`, and `HS512`.

/// details | View code
    type: example

/// tab | HS256<br><small>(32 bytes)</small>
```python title="with Python"
from superjwt import Alg

# generate a 32 bytes (256 bits) secret key for HMAC+SHA256
jws_alg = Alg.HS256.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'720d649040e48161e4b47c8ccf8577194d7b7ee543083fb07f036daf0d711a84'
```
```bash title="with Bash"
# generate a 32 bytes (256 bits) secret key for HMAC+SHA256
openssl rand -hex 32
#> 466bc5cfb0a7bd1cba94d72b0ff0d96d93a377d6a50ce4993e7fca7e5437d393
```
///
/// tab | HS384<br><small>(48 bytes)</small>
```python title="with Python"
from superjwt import Alg

# generate a 48 bytes (384 bits) secret key for HMAC+SHA384
jws_alg = Alg.HS384.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'c379cdc39119ff82b2584dfdff92d803d38cf574281bd6f77ac5a8478020e3fbcda228caf0d8f4e370cf684803f015d3'
```
```bash title="with Bash"
# generate a 48 bytes (384 bits) secret key for HMAC+SHA384
openssl rand -hex 48
#> 8c4e4fba8d1cd5de6a8ec68c88ae96ae116bd8a58d174f52bd301bdc0df17da43295a756f3db9a49a51c7a2e8fb3fa6b
```
///
/// tab | HS512<br><small>(64 bytes)</small>
```python title="with Python"
from superjwt import Alg

# generate a 64 bytes (512 bits) secret key for HMAC+SHA512
jws_alg = Alg.HS512.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'58ff0cd9d90969b968d2b41b3ca1fa3f99f501faabeca16cd7715139b827c99ba676b68a76cc5a75a08105220833167878b30d32e4963a10f069ee79e7413f69'
```
```bash title="with Bash"
# generate a 64 bytes (512 bits) secret key for HMAC+SHA512
openssl rand -hex 64
#> eee657e8cb83768ee1e84792c670cdef6f549d4e97d02af4674e32fe32d463a67a52ad95c79bca1589a0c10f0e2c718b558f4476f0c5b2256b34b95000ac496d
```
///
/// tab | Custom
```python title="with Python"
from superjwt import OctKey

# generate a 42-byte hex string key (default)
key = OctKey.generate(42, human_readable=True)
print(key.private_key)
#> b'b7f5bea63d48a2cf545b6f1495f07d6f1314a2f71951c2d95c7cf53a3ecdcc7af22c8b649cfa161d1658'

# generate a 42-byte raw bytes key
key = OctKey.generate(42, human_readable=False)
print(key.private_key)
#> b'o\xb7C\xb8\xb9\xd5\x97\x19\xd5<\x8a\x8a\x89s\xa73t\xf0\x93\xbc\xcc\xb8@\xe2\xe5\x85\xa0\xbcb\x05\xb5Y\xe5\xf2\xad\x902a5[Y\xa2'
```
///

///

---

### Key Pair 🔀
<em>for an **asymmetric** algorithm</em>

| Key Type | Header (Start) | Footer (End) |
| :--- | :--- | :--- |
| **Private Key** (PKCS#8) | `-----BEGIN PRIVATE KEY-----` | `-----END PRIVATE KEY-----` |
| **Public Key** (PEM) | `-----BEGIN PUBLIC KEY-----` | `-----END PUBLIC KEY-----` |

#### RSA Key Pair

Compatible with RSA signature algorithms: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, and `PS512`.

/// details | View code
    type: example

/// tab | 3072-bit
```python title="with Python"
from superjwt import RSAKey

key = RSAKey.generate(3072)

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMIIG/gIBADANBgkqhkiG9...==\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMIIBojANBgkqhkiG9w0BAQ...IDAQAB\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate a 3072 bits RSA private key in PKCS#8 format
openssl genpkey -algorithm RSA -out private_key_rsa.pem -pkeyopt rsa_keygen_bits:3072

# generate the public key
openssl pkey -pubout -in private_key_rsa.pem -out public_key_rsa.pem
```
///
/// tab | 4096-bit
```python title="with Python"
from superjwt import RSAKey

key = RSAKey.generate(4096)

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMIIJQgIBADANBgkqhkiG9...==\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMIICIjANBgkqhkiG9w0BAQ...IDAQAB\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate a 4096 bits RSA private key in PKCS#8 format
openssl genpkey -algorithm RSA -out private_key_rsa.pem -pkeyopt rsa_keygen_bits:4096

# generate the public key
openssl pkey -pubout -in private_key_rsa.pem -out public_key_rsa.pem
```
///
/// tab | 2048-bit
```python title="with Python"
from superjwt import RSAKey

key = RSAKey.generate(2048)

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9...CQZaE0rgg8=\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQ...IDAQAB\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate a 2048 bits RSA private key in PKCS#8 format
openssl genpkey -algorithm RSA -out private_key_rsa.pem -pkeyopt rsa_keygen_bits:2048

# generate the public key
openssl pkey -pubout -in private_key_rsa.pem -out public_key_rsa.pem
```
///

/// warning | RSA Key Sizes
- **3072 bits**: The default, and the size to choose for a new key.
- **4096 bits**: A higher security level, but signing takes significantly more processing power.
- **2048 bits**: The smallest size that is accepted. Only use it for a system that cannot use a larger key.
///

///


#### Elliptic Curve (ECDSA)

Compatible with these ECDSA signature algorithms: `ES256`, `ES256K`, `ES384`, and `ES512`. Choose `ES384` for a new key, see [why](./jwt/signing-algorithms.md#curves-of-256-bits).

/// details | View code
    type: example

/// tab | ES384 with<br>`secp384r1` curve
```python title="with Python"
from superjwt import Alg

jws_alg = Alg.ES384.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMIG2AgEAMBAGByqGSM...OeQp9Vu15j3M=\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMHYwEAYHKo...XcAznkKfVbteY9z\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate a private key for ECDSA with secp384r1 curve
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out private_key_p384.pem

# generate the public key
openssl pkey -pubout -in private_key_p384.pem -out public_key_p384.pem
```
///
/// tab | ES256 with<br>`secp256r1` curve
```python title="with Python"
from superjwt import Alg

jws_alg = Alg.ES256.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGAgEGC...aOcF4E+n9/wc\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMFkwEwYHKo...jnBeBPp/f8HA==\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate a private key for ECDSA with secp256r1 curve
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out private_key_p256.pem

# generate the public key
openssl pkey -pubout -in private_key_p256.pem -out public_key_p256.pem
```
///
/// tab | ES256K with<br>`secp256k1` curve
```python title="with Python"
from superjwt import Alg

jws_alg = Alg.ES256K.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMIGEAgEAMBAGByqGSM...QYnLhTnBnCKLQMe\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMFkwEwYHKo...jnBeBPp/f8HA==\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate a private key for ECDSA with secp256k1 curve
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out private_key_secp256k1.pem

# generate the public key
openssl pkey -pubout -in private_key_secp256k1.pem -out public_key_secp256k1.pem
```
///
/// tab | ES512 with<br>`secp521r1` curve
```python title="with Python"
from superjwt import Alg

jws_alg = Alg.ES512.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMIGEAgEAMBAGByqGSM...QYnLhTnBnCKLQMe\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMFkwEwYHKo...jnBeBPp/f8HA==\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate a private key for ECDSA with secp521r1 curve
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out private_key_p521.pem

# generate the public key
openssl pkey -pubout -in private_key_p521.pem -out public_key_p521.pem
```
///

///

#### Octet Key Pair (EdDSA)

Compatible with these EdDSA signature algorithms: `Ed25519` and `Ed448`. Choose `Ed448` for a new key, see [why](./jwt/signing-algorithms.md#eddsa).

/// details | View code
    type: example

/// tab | Ed448
```python title="with Python"
from superjwt import Alg

jws_alg = Alg.Ed448.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMEcCAQAwBQYDK2...CHJRpieeRB4RR6VZA==\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMEMwBQYDK2VxA...Rle7Dh0PZxkvBa6A\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate an Ed448 private key
openssl genpkey -algorithm ED448 -out private_key_ed448.pem

# generate the public key
openssl pkey -pubout -in private_key_ed448.pem -out public_key_ed448.pem
```
///
/// tab | Ed25519
```python title="with Python"
from superjwt import Alg

jws_alg = Alg.Ed25519.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2...tRRQq/r9bcmGe2ODBBz\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwA...aL4MNzotMRLDwHw=\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate an Ed25519 private key
openssl genpkey -algorithm ED25519 -out private_key_ed25519.pem

# generate the public key
openssl pkey -pubout -in private_key_ed25519.pem -out public_key_ed25519.pem
```
///

///

#### Algorithm Key Pair (ML-DSA)

Compatible with these signature algorithms, which resist quantum computers: `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`. Choose `ML-DSA-65` for a new key, see [why](./jwt/signing-algorithms.md#ml-dsa). In Python, it is `Alg.ML_DSA_65`, as a name cannot have a `-`. As a text, it is always `"ML-DSA-65"`.

/// details | View code
    type: example

/// tab | ML-DSA-65
```python title="with Python"
from superjwt import Alg

jws_alg = Alg.ML_DSA_65.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMDQCAQAwCwYJYIZIAWUDBAMS...kvPw0+L/dlgZ\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMIIHsjALBglghkgBZQMEAxID...81OXQRes9NNl\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate an ML-DSA-65 private key, with OpenSSL 3.5 or later
openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out private_key_ml_dsa_65.pem

# generate the public key
openssl pkey -pubout -in private_key_ml_dsa_65.pem -out public_key_ml_dsa_65.pem
```
///
/// tab | ML-DSA-44
```python title="with Python"
from superjwt import Alg

jws_alg = Alg.ML_DSA_44.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMDQCAQAwCwYJYIZIAWUDBAMR...rl75SiA+Lz2E\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMIIFMjALBglghkgBZQMEAxED...LYCizOx4fuI=\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate an ML-DSA-44 private key, with OpenSSL 3.5 or later
openssl genpkey -algorithm ML-DSA-44 -provparam ml-dsa.output_formats=seed-only -out private_key_ml_dsa_44.pem

# generate the public key
openssl pkey -pubout -in private_key_ml_dsa_44.pem -out public_key_ml_dsa_44.pem
```
///
/// tab | ML-DSA-87
```python title="with Python"
from superjwt import Alg

jws_alg = Alg.ML_DSA_87.get_instance()
key = jws_alg.generate_key()

print(key.private_key)
#> b'-----BEGIN PRIVATE KEY-----\nMDQCAQAwCwYJYIZIAWUDBAMT...q56+bea/RHl8\n-----END PRIVATE KEY-----\n'

print(key.public_key)
#> b'-----BEGIN PUBLIC KEY-----\nMIIKMjALBglghkgBZQMEAxMD...d0DnV7XgcQ==\n-----END PUBLIC KEY-----\n'
```
```bash title="with Bash"
# generate an ML-DSA-87 private key, with OpenSSL 3.5 or later
openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only -out private_key_ml_dsa_87.pem

# generate the public key
openssl pkey -pubout -in private_key_ml_dsa_87.pem -out public_key_ml_dsa_87.pem
```
///

///

/// warning | A key made by OpenSSL
The private key must only have its *seed*, which is what `seed-only` asks for above. Without this option, OpenSSL also writes what it computes from the seed, and `cryptography` does not read the file. To convert such a key:

```bash
openssl pkey -in key.pem -provparam ml-dsa.output_formats=seed-only -out seed.pem
```
///

ML-DSA needs OpenSSL 3.5 or later in `cryptography`. The packages of PyPI have it, but those of a Linux distribution can use an older one: `AKPKey.generate()` then raises an [`AlgorithmNotSupportedError`](error-handling.md#algorithmnotsupportederror), and the other algorithms still work.

### Load and Write Keys 📂

`encode()` and `decode()` take a key as its text, but then they read and check it each time. Load it once, when your application starts: with an RSA private key, a token is signed about 50 times faster.

```python
from superjwt import Alg, RSAKey, decode, encode

pem = RSAKey.generate().export_private_key_pem()  # yours comes from a file or a secret

signing_key = RSAKey.import_signing_key(pem)
compact = encode({"sub": "user"}, signing_key, Alg.RS256)

# for the application that verifies the tokens, which must not have the private key
public_pem = signing_key.export_public_key_pem()

verifying_key = RSAKey.import_verifying_key(public_pem)
claims = decode(compact, verifying_key, Alg.RS256)
```

`RSAKey`, `ECKey`, `OKPKey` and `AKPKey` have the same methods:

- `import_signing_key()` loads a private key, and `import_verifying_key()` a public one. An `OctKey`, which is an HMAC secret, has both too, and they do the same.
- `export_private_key_pem()` and `export_public_key_pem()` write a key in PEM format.
- `get_public_key()` makes a key that can only verify, and `has_private_part` says whether a key can sign.

`usable_algorithms` lists the algorithms that a key can be used with.

---

## JSON Web Keys (JWK)

A JWK is a key written in JSON ([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)). `import_jwk()` reads one, given as a `dict` or as its JSON text, and `export_jwk()` writes one:

```python
from superjwt import Alg, ECKey, decode, encode, export_jwk, import_jwk, jwk_thumbprint

key = ECKey.generate("P-384")
key.kid = jwk_thumbprint(key)  # a name that only depends on the key (RFC 7638)

public_jwk = export_jwk(key)
print(public_jwk)
#> {
#>     'kty': 'EC', 'crv': 'P-384', 'x': 'hYd3QyBrwT6xlGm...', 'y': 'Q0mWc9TzVb2nKfe...',
#>     'kid': 'Zpq8vJ0YzGvEX1f...', 'alg': 'ES384', 'use': 'sig'
#> }

compact = encode({"sub": "user"}, key, Alg.ES384)
claims = decode(compact, import_jwk(public_jwk), Alg.ES384)
```

/// warning | The private part
`export_jwk()` only writes the public part of a key. With `private=True` it writes the whole key: keep this result as safe as a PEM private key. An HMAC secret has no public part, so it is only written with `private=True`.
///

A key keeps three members of its JWK, which you can also set on a key that comes from PEM:

- `key.kid`: the name of the key.
- `key.alg`: the only algorithm that the key can be used with. Choose one for your RSA keys, which fit six algorithms.
- `key.key_ops`: `["sign"]` or `["verify"]`, for a key that must only do one of them.

`import_jwk()` raises an [`InvalidKeyError`](error-handling.md#invalidkeyerror) for a key that is not for signatures, that has a missing or wrong member, or whose public part does not match its private part. The certificates of a JWK (`x5c`, `x5u`) are ignored.

---

## Key Sets and Key Rotation

With several keys, each key has a name, its `kid`, and each token says in its headers which key signed it. `decode_with_key_set()` finds the key in a set that you trust:

```python
from superjwt import Alg, ECKey, KeySet, decode_with_key_set, encode

old_key = ECKey.generate("P-384")
old_key.kid = "2026-11"
new_key = ECKey.generate("P-384")
new_key.kid = "2026-12"

# encode() writes the 'kid' of the key in the headers
compact = encode({"sub": "user"}, new_key, Alg.ES384)

# tokens signed with the old key are valid until you remove it from the set
keys = KeySet([new_key, old_key])
claims = decode_with_key_set(compact, keys)

# what you publish for the services that verify your tokens, without any private part
print(keys.to_jwks())
#> {'keys': [{'kty': 'EC', 'crv': 'P-384', 'x': '...', 'y': '...', 'kid': '2026-12', ...}, ...]}
```

A token only chooses a key by its name. The algorithm is the one of the key, not the one that the token asks for, so set `key.alg` on RSA keys and HMAC secrets, which fit several. A key or an address written in the token (`jwk`, `jku`, `x5c`, `x5u`) is never used. A token without `kid` is only accepted if the set has a single key, and a token with a `kid` only if a key of the set has this name.

### The Published Keys of an Identity Provider

Google, Microsoft, GitHub and others publish their public keys as a JWKS ([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517#section-5)). Give its address to a `RemoteKeySet`, which downloads the keys when they are needed. For your own API, [Verify Access Tokens](integrations/production.md) has a complete file to copy, with the [settings of each provider](integrations/providers.md).

```python
from typing import Literal

from superjwt import Alg, JWTClaims, JWTDatetimeInt, RemoteKeySet, decode_with_key_set


class GoogleClaims(JWTClaims):
    iss: Literal["https://accounts.google.com"]
    aud: Literal["your-client-id"]
    sub: str
    exp: JWTDatetimeInt


# one for the whole application
google_keys = RemoteKeySet("https://www.googleapis.com/oauth2/v3/certs", [Alg.RS256])


def read_google_token(compact: str) -> GoogleClaims:
    return decode_with_key_set(compact, google_keys, validation=GoogleClaims)
```

- **Give the algorithms** that this provider uses, and only them.
- **Always check `iss` and `aud`**, as [here](user-guide.md#check-the-issuer-and-the-audience). The same keys sign the tokens of all the applications of the provider.
- **Never take the address of the keys from a token.** Write it in your configuration, or read it from the `jwks_uri` of the provider's discovery document. It must start with `https://`, and a redirect to another address is not followed.
- **In async code**, call it in a thread, because it sometimes waits for a download: `await asyncio.to_thread(read_google_token, compact)`.

The [examples for each framework](integrations/index.md) use it.

#### When the Keys Are Downloaded

- **At the first token**, or when you call `google_keys.load()`, for instance when your application starts.
- **Every 10 minutes**, or `renew_after` seconds. One thread does it while the others use the keys that they have. A key that the provider removes is refused after that.
- **When a token names an unknown key**, because the provider may have a new one, but at most once a minute: anyone can send you a token with a random `kid`.

If the provider does not answer, the keys are used for one day, or `keep_for` seconds, and each failure is a warning in the logs of `superjwt.remote_keys`. Without any key to use, `decode_with_key_set()` raises a [`KeysUnavailableError`](error-handling.md#keysunavailableerror).

#### The Keys That Are Left Out

`google_keys.load().skipped` tells which keys of the document cannot be used, and why. This is the case of a key for another algorithm or for encryption, a weak key, a secret, and of all the keys that share the same `kid`. A document that is not correct JSON is refused as a whole.

`EdDSA`, the former name of `Ed25519` and `Ed448`, is not supported: neither the keys nor the tokens of a provider that uses it can be read.

#### With Your Own HTTP Client

If you have the document already, or need a special way to get it, `KeySet.from_jwks()` reads it as text or as a `dict`:

```python
from superjwt import Alg, ECKey, KeySet

document = KeySet([ECKey.generate("P-384")]).to_jwks()  # what you have downloaded

keys = KeySet.from_jwks(document, algorithms=[Alg.ES384])
```

This set does not change. To renew it, make another one with the new document.
