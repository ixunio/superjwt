
# Signing Algorithms

The signature of a token proves who made it, and that nobody has changed it since. The `alg` header says which algorithm made the signature, but the application that verifies the token must know which one to expect: it never lets the token choose.

There are two kinds of algorithms:

- **Symmetric** (HMAC): the same secret signs and verifies.
- **Asymmetric** (RSA, ECDSA, EdDSA): a private key signs, and a public key verifies.

---

## Which Algorithm to Choose

| Who verifies your tokens | Choose | Why |
|---|---|---|
| The application that signs them, or a few services that you fully trust | `HS256` | The simplest and the fastest, with the shortest tokens |
| Other services, or other companies | `ES384` | They only have the public key, so they cannot make a token |
| The same, when all of them use SuperJWT or a library that supports `Ed448` | `Ed448` | Tokens are verified twice as fast as with `ES384`, and the curve is larger |
| A system that does not support `ES384` | `RS256`, with a key of 3072 bits | Supported almost everywhere |

When you verify the tokens of an identity provider, use the algorithm that it chose: see [The Published Keys of an Identity Provider](../algorithms.md#the-published-keys-of-an-identity-provider).

To make a key, see [How to Generate Keys](../algorithms.md#how-to-generate-keys).

---

## Symmetric Algorithms

### HMAC

| Algorithm | Hash | Smallest secret |
|---|---|---|
| `HS256` | SHA-256 | 32 bytes |
| `HS384` | SHA-384 | 48 bytes |
| `HS512` | SHA-512 | 64 bytes |

`HS256` is strong enough for nearly everyone. The other two are for rules that ask for a longer hash.

/// warning | Whoever can verify can also sign
Every application that verifies your tokens has the secret. If an attacker takes it from one of them, they can make any token. Use an asymmetric algorithm as soon as you do not fully trust all of them.
///

---

## Asymmetric Algorithms

Only the application that signs has the private key. You can give the public key to anyone, or [publish it](../algorithms.md#key-sets-and-key-rotation).

### RSA

| Algorithm | Padding | Hash |
|---|---|---|
| `RS256`, `RS384`, `RS512` | PKCS#1 v1.5 | SHA-256, SHA-384, SHA-512 |
| `PS256`, `PS384`, `PS512` | PSS | SHA-256, SHA-384, SHA-512 |

- `RS256` is the asymmetric algorithm that most systems support.
- `PS256` has a more robust design. Prefer it if every application that verifies your tokens supports it.
- The size of the key sets the security level, not the hash: `RS512` is not stronger than `RS256` with the same key. Use 3072 bits.
- Signatures are fast to verify, but slow to make, and they are long.

### ECDSA

| Algorithm | Curve | Hash |
|---|---|---|
| `ES256` | P-256 | SHA-256 |
| `ES384` | P-384 | SHA-384 |
| `ES512` | P-521 | SHA-512 |
| `ES256K` | secp256k1 | SHA-256 |

- Keys and signatures are much shorter than with RSA.
- Choose `ES384` for a new key, see [Curves of 256 Bits](#curves-of-256-bits).
- `ES256K` is mostly used with blockchains.
- Each signature needs a new random number, which must stay secret. SuperJWT leaves this to `cryptography`: it only matters if you sign with something else.

### EdDSA

| Algorithm | Size of the curve |
|---|---|
| `Ed25519` | 255 bits, so among the [curves of 256 bits](#curves-of-256-bits) |
| `Ed448` | 448 bits |

- `Ed448` verifies a token [twice as fast](#sizes-and-speed) as `ES384`, with a larger curve. Choose it if you decide which library verifies your tokens.
- A signature does not need a random number, unlike with ECDSA.
- Few libraries support `Ed448` under this name. In December 2026, `joserfc` and `jwcrypto` read these tokens, but `PyJWT`, `python-jose` and the JavaScript library `jose` do not. All of them read `ES384`.
- `EdDSA` is the former name of both ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)). SuperJWT refuses a token that uses it.

---

## Curves of 256 Bits

For a new key, choose `ES384` rather than `ES256`, `ES256K` or `Ed25519`. In December 2026, larger curves became the advice wherever post-quantum cryptography cannot be used yet:

- The German cybersecurity agency (BSI) [advises](https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html) curves of at least 384 bits.
- From March 15, 2027, Google Chrome [will refuse](https://blog.google/security/keeping-https-connections-safe-in-chrome/) the certificate of a public website if it depends on a P-256 key of a certificate authority.
- By January 15, 2027, Cloudflare [will have moved](https://blog.cloudflare.com/pq-your-domain/) the website certificates that it manages from P-256 to P-384.

This is a precaution: the BSI sees no acute danger, and Google and Cloudflare are replacing website certificates, not tokens. **You can keep the keys that you have.** SuperJWT signs and verifies with these algorithms without any warning, and many identity providers use them.

`Ed448` is not concerned, as its curve is larger: it is a [good choice](#eddsa) too, if every application that verifies your tokens supports it.

---

## Quantum Computers

A large quantum computer could find a private key from its public key. None exists today that can do it, but the algorithms must be replaced before one does.

- **HMAC is not concerned.** You can keep `HS256`, `HS384` and `HS512`.
- **RSA, ECDSA and EdDSA will all have to be replaced**, whatever the size of the key. The American standards institute (NIST) [plans](https://csrc.nist.gov/pubs/ir/8547/final) to deprecate them after 2030 and to disallow them after 2035, and [has announced](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) an earlier timeline.
- **ML-DSA will replace them** for tokens ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)). Its signatures are long: a token has more than 3000 characters. SuperJWT does not support it yet.

To be ready, give a name to your keys and verify with a [key set](../algorithms.md#key-sets-and-key-rotation): you can then change the algorithm without refusing the tokens that are still valid.

---

## Sizes and Speed

The length is the one of a token with five usual claims. The times are for one signature on a laptop: what matters is how they compare.

| Algorithm | Signature (bytes) | Token (characters) | Sign (ms) | Verify (ms) |
|---|---|---|---|---|
| `HS256` | 32 | 215 | 0.002 | 0.002 |
| `ES256` | 64 | 258 | 0.02 | 0.06 |
| `Ed25519` | 64 | 261 | 0.02 | 0.07 |
| `ES384` | 96 | 300 | 0.12 | 0.26 |
| `Ed448` | 114 | 324 | 0.12 | 0.13 |
| `ES512` | 132 | 348 | 0.17 | 0.32 |
| `RS256`, `PS256` with 3072 bits | 384 | 684 | 1.4 | 0.03 |

These times are for a key that is already loaded: see [Load and Write Keys](../algorithms.md#load-and-write-keys).

---

## Security Advice

1. **Choose the algorithm yourself.** Never read it from the token. The algorithm `none`, a token without any signature, does not exist in SuperJWT.
2. **Use strong keys**, made by a tool and not by hand. SuperJWT [refuses](../algorithms.md#key-sizes) the ones that are too short.
3. **Protect the secrets and the private keys.** Keep them in a secret manager, and only give them to the applications that need them.
4. **Be ready to replace a key.** Give it a name, its `kid`, and use a [key set](../algorithms.md#key-sets-and-key-rotation).

See also the [Best Practices](../best-practices.md) for the rest of the token.
