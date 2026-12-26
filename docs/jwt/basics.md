
# JWT Basics

## What is a JWT?

**JWT (JSON Web Token)** is an open standard ([RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519)) that defines a compact, URL-safe way to transmit **claims** (a JSON object) between parties.

In most real-world applications, a JWT is a **signed token** (a JWS) whose payload follows the JWT claims conventions.

JWTs are commonly used for:

- **Web authentication / API auth**: clients send a token on each request.
- **Information exchange**: recipients can verify the data was signed by a trusted issuer.
- **Stateless sessions**: the token carries session context so the server doesn’t need session storage.

/// warning | SuperJWT support
SuperJWT currently supports **signed JWTs (JWS)**, not **encrypted JWTs (JWE)**.

Throughout the documentation, “JWT” refers to a JWT payload embedded in a JWS (compact serialization).
///

---

## JWT vs JWS vs JWE

JWT, JWS, and JWE are related standards:

- **JWS (JSON Web Signature)** ([RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515)) defines *how to sign* data and how the token is serialized.
- **JWT (JSON Web Token)** ([RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519)) defines *the meaning and common fields* of the JSON payload (claims).
- **JWE (JSON Web Encryption)** ([RFC 7516](https://datatracker.ietf.org/doc/html/rfc7516)) defines *how to encrypt* a token. (Not supported by SuperJWT.)

In practice, **a signed JWT is a JWS**: the JWS “payload” is a JSON object containing JWT claims.

Relationship between JWT and JWS:

```
┌─────────────────────────────────────┐
│             JWS Token               │
│       (JSON Web Signature)          │
│                                     │
│     Header . Payload . Signature    │
│                 │                   │
│                 ▼                   │
│  ┌───────────────────────────────┐  │
│  │          JWT Claims           │  │
│  │    (JSON Web Token Payload)   │  │
│  └───────────────────────────────┘  │
└─────────────────────────────────────┘
```

**Simply put:**

- **JWS** provides the signing mechanism and structure
- **JWT** defines the standard claims and semantics for the payload
- What people call a **JWT** is typically a JWS token with JWT-formatted claims

---

## Token Structure

Signed JWTs use the JWS **compact serialization** format:

```
[Header].[Payload].[Signature]
```

All three parts are **Base64URL-encoded** and separated by dots (`.`).

**Example token** (line breaks added for readability):

```yaml
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9  # (1)
.
eyJzdWIiOiJ1c2VyMTIzIiwiaWF0IjoxNzM0MTM0NDAwfQ  # (2)
.
OpOSSw7e485LOP5PrzScxHb7SR6sAOMRckfFwi4rp7o # (3)
```

1. **Header** (Base64URL-decoded):
```json
{
  "alg": "HS256",
  "typ": "JWT"
}
```

2. **Payload** (Base64URL-decoded):
```json
{
  "sub": "user123",
  "iat": 1734134400
}
```

3. **Signature** (binary data encoded as Base64URL).

For a detailed breakdown of header fields and registered claims, see [JWT Content](content.md).

---

## How JWT/JWS Works

### Token Creation (Encode)


```mermaid
graph TB
    A["`*header*
    (JSON)`"] --> B("Base64URL encode")
    C["`*payload*
    (JSON)`"] --> D("Base64URL encode")
    D --> F["`*payload*
    (encoded)`"]
    B --> E["`*header*
    (encoded)`"]
    E --> H("`Sign
    *header.payload*`")
    F --> H
    G["`**Your** key`"] --> H
    Y["`**Your** algorithm`"] --> H
    H --> I("Base64URL encode")
    I --> S["`*signature*
    (encoded)`"]
    S --> J["`Compact token
    *header.payload.signature*`"]
    F --> J
    E --> J
```

**Steps:**

1. Create the JOSE header (algorithm and token type).
2. Create the payload with JWT claims.
3. Base64URL encode both the header and the payload.
4. Concatenate them with a dot: `encoded_header.encoded_payload`.
5. Sign this string with your key and your algorithm, the one that the header names.
6. Base64URL encode the signature.
7. Concatenate all three parts: `header.payload.signature`.

### Token Verification (Decode)

```mermaid
graph TD
    A["`Compact token
    *header.payload.signature*`"] --> B["`Does the header name
    **your** algorithm?`"]
    H["`**Your** algorithm`"] --> B
    B -->|Yes| I["`Is the signature of
    *header.payload* correct?`"]
    K["`**Your** key`"] --> I
    I -->|Yes| G["`Decode the payload:
    are the claims accepted?`"]
    G -->|Yes| V["Valid token"]
    B -->|No| R["Token refused"]
    I -->|No| R
    G -->|No| R
```

**Steps:**

1. Split the token by dots (`.`) into three parts.
2. Take the key and the algorithm from **your own configuration**.
3. Check that the `alg` of the header is this algorithm, and refuse the token otherwise.
4. Verify the signature over `encoded_header.encoded_payload`, exactly as it was received:
   - With HMAC, compute the signature again with the secret, and compare the two in constant time.
   - With RSA, ECDSA, EdDSA and ML-DSA, verify it with the public key.
5. Only then decode the payload, and check its claims: is the token expired, does it come from
   the expected issuer, is it meant for this application?

/// danger | A token never chooses its algorithm
Anyone can write anything in the header of a token. A program that verifies a token with the
algorithm that its header names can be told to use `none`, or to use a public key as an HMAC
secret, and so to accept a forged token. This is why `decode()` always asks for the algorithm.
///

---

## Security Model

### What JWT/JWS provides

- **Integrity**: detects if the token has been tampered with.
- **Authentication**: verifies the token was created by someone with the correct key.
- **Non-repudiation**: the issuer cannot deny signing (when using asymmetric keys).

### What JWT/JWS does not provide

- **Confidentiality**: the payload is only Base64URL-encoded, **not encrypted**.
- **Privacy**: anyone can decode and read the payload.

/// danger | Important Security Note
JWTs are **signed, not encrypted**. The payload is only Base64URL-encoded, which means anyone can decode and read it. Never store sensitive information like passwords, credit card numbers, or private keys in JWT claims.
    
If you need encryption, use **JWE (JSON Web Encryption)** instead, which SuperJWT may support in a future version.

///

---

## Where to put JWTs

Most APIs carry JWTs in the `Authorization` header:

```http
Authorization: Bearer <token>
```

If you store JWTs in browsers, be deliberate about your threat model:

- **HTTP-only cookies** reduce exposure to XSS (but you must handle CSRF).
- **Web storage** (localStorage/sessionStorage) is easier but exposes tokens to XSS.

A cookie has 4096 bytes at most, and servers limit the size of the headers: see [Long Tokens in Headers and Cookies](signing-algorithms.md#long-tokens-in-headers-and-cookies).

---

## Base64URL Encoding

JWT uses **Base64URL encoding** (not standard Base64) which is URL-safe:

**Differences from standard Base64:**

- Replaces `+` with `-`
- Replaces `/` with `_`
- Removes padding `=` characters

This makes tokens safe to use in:

- URLs (query parameters)
- HTTP headers (Authorization header)
- Cookies
- POST form data

**Example:**

```python
import base64

data = b"\xfb\xef\xff JWT"

print(base64.b64encode(data).decode())
#> ++//IEpXVA==
print(base64.urlsafe_b64encode(data).rstrip(b"=").decode())
#> --__IEpXVA
```

---

## Common Use Cases

### 1. Authentication

```
User Login → Server Issues JWT → Client Stores Token → 
Client Sends Token with Requests → Server Verifies Token → Access Granted
```

### 2. Single Sign-On (SSO)

One token can authenticate across multiple services without additional authentication:

```
Login at Service A → Get JWT → 
Access Service B (same JWT) → Access Service C (same JWT)
```

### 3. Secure Information Exchange

Safely transmit information between parties:

```python
from superjwt import Alg, decode, encode

secret_key = "your-secret-key-of-len-32-bytes!"

# Party A creates and signs a JWT
token = encode({"data": "some_info"}, secret_key, Alg.HS256)

# Party B receives and verifies
claims = decode(token, secret_key, Alg.HS256)
# If verification succeeds, Party B knows:
# 1. The token came from someone with the secret key
# 2. The data hasn't been tampered with
```

---

## When to Use JWT

**✅ Use JWT when:**

- Building stateless, scalable APIs.
- Implementing a microservices architecture.
- Sharing authentication across domains.
- Avoiding server-side session storage.
- Building Single Page Applications (SPAs).
- Implementing mobile app authentication.

**❌ Consider alternatives when:**

- You need instant token revocation.
- You are storing large amounts of data.
- You require high security for sensitive operations.
- You are managing long-lived sessions.
- You are building traditional server-rendered applications.

---

## Next Steps

Now that you understand the basics of JWT and JWS:

- Learn about [JWT Content](content.md) - Standard claims, JOSE headers, and payload structure
- Explore [Signing Algorithms](signing-algorithms.md) - HMAC, RSA, ECDSA, and EdDSA
- Check the [Getting Started Guide](../index.md) - Practical usage with SuperJWT
- Add [JWT authentication to your application](../integrations/index.md) - Complete examples for FastAPI, Flask, Django and others

---

## References

- [RFC 7519 - JSON Web Token (JWT)](https://datatracker.ietf.org/doc/html/rfc7519)
- [RFC 7515 - JSON Web Signature (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)
- [JOSE Working Group](https://datatracker.ietf.org/wg/jose/about/) - IETF standards body
