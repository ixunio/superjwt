# Changelog

## v0.10.0 (2026-12-27)

### New (✨)

- The algorithms `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)), which resist quantum computers, with their keys `AKPKey` in PEM and JWK formats ([#113]). `ML-DSA-65` is the default of `AKPKey.generate()`. Its tokens are long, and do not fit in a cookie: see [Long Tokens in Headers and Cookies](https://ixunio.github.io/superjwt/latest/jwt/signing-algorithms/#long-tokens-in-headers-and-cookies)
- `RemoteKeySet` downloads the [published keys of an identity provider](https://ixunio.github.io/superjwt/latest/algorithms/#the-published-keys-of-an-identity-provider), renews them and finds the new ones, to use with `decode_with_key_set()`. If there is no key to use, it raises the new `KeysUnavailableError`

### Security (🔒)

- An ML-DSA key is refused as an HMAC secret. Version 0.9.0 accepts some of them: a public key in the format of OpenSSH, or alone as in a JWK, and a private key made by OpenSSL, without its PEM markers

### Changes (♻️)

- `RSAKey.generate()` makes a key of 3072 bits instead of 2048, and so does `generate_key()` of the RSA algorithms. Signing with it is slower, and a token has 170 more characters. A key of 2048 bits is still accepted, and made with `generate(2048)`

### Documentation (📖)

- Examples to [protect an application](https://ixunio.github.io/superjwt/latest/integrations/) with FastAPI, Starlette, Flask, Django, Django REST framework, aiohttp, Werkzeug and MCP servers: simple ones, and for production with the published keys of an identity provider, such as [Auth0, Okta, Microsoft Entra ID, Cognito or Keycloak](https://ixunio.github.io/superjwt/latest/integrations/providers/) ([#97])
- How to write [your own login service](https://ixunio.github.io/superjwt/latest/integrations/login-service/), with key rotation and refresh tokens
- `ES384` is the algorithm to choose for a new asymmetric key, instead of `Ed25519` or `ES256`, or `Ed448` if every application that verifies your tokens supports it. Nothing changes for the keys that you have: see [why](https://ixunio.github.io/superjwt/latest/jwt/signing-algorithms/#curves-of-256-bits)
- The page about the [signing algorithms](https://ixunio.github.io/superjwt/latest/jwt/signing-algorithms/) is rewritten: shorter, with measured sizes and times, and what quantum computers change

## v0.9.0 (2026-12-23)

### Upgrading from 0.8 (⚠️)

These changes can ask for a change in your code:

- Python 3.11, `cryptography` 48.0.1 and `pydantic` 2.11 are the oldest supported versions
- A key that is too short is refused: an HMAC secret needs 32 bytes for `HS256`, 48 for `HS384` and 64 for `HS512`, and an RSA key 2048 bits. If you cannot replace it yet, import it with `allow_weak=True`
- `Validation.Flags.DISABLE` is now `Validation.DISABLE`, and `None` no longer disables the validation
- `ValidationConfig` has no `enabled` and no `forward_pydantic_model` option any more: use `Validation.DISABLE` or `model`
- `headers_validation` takes a model that inherits from `JOSEHeader`, or a `Validation`, no longer a `ValidationConfig`
- The time, the leeway and `allow_future_iat` are not fields named `internal__...` any more: use `ValidationConfig`, or `spoof_time()`, `set_leeway()` and `allow_future_iat()` on your claims. Overriding the `now` property has no effect on the checks
- A model that would not check `'exp'`, `'nbf'` or `'iat'`, or that has two fields with the same name in a token, raises a `TypeError`: see [Custom Models](https://ixunio.github.io/superjwt/latest/user-guide/#custom-models)
- An instance of a model is signed as it is, which is the text of `to_json()`. Its validators still check it, but what they change at that moment is not signed
- The `private_key` and `public_key` of a key can only be read. Changing them had no effect on an asymmetric key
- A detached payload is best given as the text that was received. A `dict` must have the names in the order that was signed
- Import from `superjwt` and `superjwt.exceptions` only. The module `superjwt.shared` is gone, and the other ones are internal
- The text of most errors has changed

### New (✨)

- Several keys, for key rotation or for the keys that an identity provider publishes (JWKS): `KeySet` and `decode_with_key_set()`, which raises an `UnknownKeyError` for a key that is not in the set ([#98])
- Keys in JSON (JWK): `import_jwk()`, `export_jwk()` and `jwk_thumbprint()` ([#98])
- A key can have a name, `key.kid`, which `encode()` writes in the headers, and be limited to one algorithm with `key.alg`, or to signing or verifying with `key.key_ops`
- `get_public_key()` makes a key that can only verify, and `has_private_part` and `usable_algorithms` say what a key can do
- `decode()` is typed: a type checker knows that the claims are an instance of your model
- `ClaimsValidationError` and `HeadersValidationError` have the details of each fault in `validation_errors`
- `Key` and `Operation` can be imported from `superjwt`
- Python 3.15 is supported ([#44])

### Security (🔒)

*Tokens*

- A token could choose the time at which it was checked, with a claim named `internal__now`: an expired token was accepted. In a claims model inside another one, `internal__leeway` and `internal__allow_future_iat` worked too
- `ValidationConfig(leeway=0)`, without a model, accepted expired tokens
- The claims of a detached payload were read from what was received, not from what was signed: whoever sent the payload could add some
- An `alias_generator`, an alias or a computed field in a claims model could hide `'exp'`, and an expired token was accepted
- A claim of the token could take the place of a field that the model reads under another name, in `to_dict()` and in a token encoded again
- The model given in `headers_validation` was ignored for a token with the default headers
- With an infinite leeway or `NaN`, no token ever expired. Neither did a token with an infinite `'exp'`, when the model declares it as a number
- A date above 20 billion was read as milliseconds, so a token for the year 5138 was valid since 1973
- The same token could be written in several ways, which defeats a list of revoked tokens: `=` is refused at the end of its parts
- The signature is verified before anything is read from the payload

*Keys*

- `OctKey` refuses an asymmetric key, which would let anyone sign with the public key, in many more formats: PEM in all its layouts, DER, JWK and OpenSSH, as they are, in Base64 or in UTF-16
- A public key for which anyone can sign is refused: an RSA key with an exponent of 1, or an `Ed25519` or `Ed448` key of small order
- `import_key()` ignored a public key that did not match the private key, with `derive_public_key=False`

*Errors*

- The text of an error, and its traceback, no longer show the values of the claims, which can be personal data, or a key

### Changes (♻️)

- `ValidationConfig` refuses an option that it does not know, such as `audience=`, and a value of the wrong type
- The `model` of a `ValidationConfig` is always used. `encode()` ignored it when the claims were an instance of another model
- `to_json()` writes a field under its alias, as `encode()` does
- `'nbf'` can be earlier than `'iat'` in a token that is decoded, as RFC 7519 allows
- `with_expiration()` without a duration raises a `ValueError`, instead of making claims that are already expired
- Every fault of a key raises an `InvalidKeyError`, and an argument of the wrong type a `TypeError`
- `OctKey.generate()` refuses a size under 32 bytes, and `RSAKey.generate()` under 2048 bits, its new default
- `import_key()` takes `derive_public_key` by its name only
- `set_max_token_bytes()` refuses anything else than a positive number of bytes
- `typing-extensions` is no longer a dependency
- The new checks take some time: about 13 microseconds more for `encode()` and 5 for `decode()`, with a small token

### Fixes (🐛)

- Every malformed token raises an `InvalidTokenError`. Some raised a `UnicodeEncodeError`, a `RecursionError`, an `AttributeError` or a `TypeError`
- Dates in a token must be numbers, not a text or `null`, and its JSON must be in UTF-8, without `NaN`, `Infinity` or lone surrogates
- A header name that is repeated is refused, and so is `'crit'` when it is null, repeats a name or lists a standard header
- A header listed in `'crit'` is accepted when your headers model declares it
- `encode()` writes a field under its alias. The claim was lost when a token was decoded, then encoded again
- `encode()` checks the dates as they are written. A model could sign a token that never expires, although its `'exp'` was accepted
- A claim given by the name of its field, when the model reads its alias, is refused instead of being signed under the wrong name
- `encode()` applied the serializers and the validators of an instance twice
- `encode()` raises an `InvalidPayloadError` or an `InvalidHeadersError` for something that JSON does not have. `NaN` was written as `null`
- A model with a computed field wrote it twice in the token
- A headers model can have a field of a type that JSON does not have, such as a `UUID`
- The time and the leeway given in `ValidationConfig` are also used for a claims model inside another one
- A detached payload with text that is not ASCII could not be verified
- A PEM key can have spaces around it, and its lines can be indented
- `export_public_key_pem()` works on a key that only has its private part

## v0.8.0 (2026-01-29)

### Changes (♻️)

*JWT & Validation*

- :zap: Performance update, SuperJWT encoding and decoding runs 3x to 8x faster ([#99]) ([#100])
- `cryptography` is now used for all algorithms and becomes a required dependency ([#99])
- Maximum token bytes size limit is now controlled with module-level `set_max_token_bytes()` ([#99])

## v0.7.0 (2026-01-18)

### Changes (♻️)

*JWT & Validation*

- **(breaking)** :boom: `decode()` now returns a Pydantic instance, matching the claims validation model (default `JWTClaims`)  ([#91])
- **(breaking)** :boom:  `JWTDatetime` is removed, `'exp'`, `'nbf'`, `'iat'` are now typed as `JWTDatetimeInt` in `JWTClaims` model and still serialize to `int`. ([#91])
- **(breaking)** :boom: `encode()` / `decode()` claims validation parameter renamed to `validation` ([#96])

### Fixes (🐛)

*JWT & Validation*

- `nbf` validation to be triggered only during decoding to allow for token creation with a Not Before claim. ([#94])

## v0.6.0 (2026-01-14)

### New (✨)

*Misc*

- Comprehensive and versioned documentation hosted on GitHub Pages with automated CI ([#84])

### Changes (♻️)

*JWT & Validation*

- **(breaking)** :boom: Stricter default behavior: use `JWTClaims` as default claims validation when decoding (and when encoding claims data is a raw dict) ([#83])
- `AlgorithmMismatchError` is now also raised during encoding when `'alg'` is valid but not matching the JWS instance (even when headers validation is disabled) ([#82])
- Trim exceptions message from uncontrolled string size ([#80])

## v0.5.0 (2026-01-12)

### New (✨)

*Algorithm & Key*

- Asymmetric JWS signature algorithms support ([#68]) ([#69]) ([#71])
    - RSA PKCS1 v1.5 (`RS256`, `RS384`, `RS512`)
    - RSA PSS (`PS256`, `PS384`, `PS512`)
    - ECDSA (`ES256`, `ES256K`, `ES384`, `ES512`)
    - EdDSA (`Ed25519`, `Ed448`)
- Pick algorithm from `Alg` str Enum ([#57])
- Asymmetric keys support ([#67]) ([#70])
    - RSA key pair 
    - EC (Elliptic Curve) key pair for ECDSA 
    - OKP (Octet Key Pair) for EdDSA
- Key generation ([#72])

*JWT & Validation*

- Validation can be configured via `ValidationConfig` and supports internal params (leeway, now,allow_future_iat) ([#62]) ([#75])
- Time integrity validation update ([#55])
    - add leeway support for `'iat'`, `'exp'`, and `'nbf'` comparison against *now*
    - new check that `'iat'` is not in the future. Can be disabled via validation config.
- Choose timestamp serialization format (`int` or `float`) ([#53])
    - Configure `JWTDatetime` default behavior (default `int`)
    - New `JWTDatetimeInt`/`JWTDatetimeFloat` field type to serialize as `int`/`float` timestamp
- Time spoofing for validation and testing purposes ([#51])

*Misc*

- CI: run tests with and without `cryptography` installed
- CI: documentation deployment

### Changes (♻️)

*JWT & Validation*

- `.with_issued_at()` and `.with_expiration()` now preserve time delta with `'iat'` ([#49])

## v0.4.1 (2026-01-03)

### Fixes (🐛)

*JWT & Validation*

- `'exp'` and `'nbf'` incorrect validation when `'iat'` was present ([#47])

## v0.4.0 (2026-01-02)

### New (✨)

*JWT & Validation*

- `JWTClaims` now raises `TokenNotYetValidError` if `'nbf'` > `'iat'` (or present time) ([#41])
- `JWT` can receive a `max_token_bytes` parameter to control the allowed max token size ([#40])
- `Validation` flag can be passed to choose between two modes: ([#39])
    - Validation.DEFAULT (default when nothing is specified)
    - Validation.DISABLE

### Changes (♻️)

*JWT & Validation*

- **(breaking)** :boom: Refactoring of public and private interfaces ([#39])
    - module-level `encode()`, `decode()` and `inspect()` are now thread safe and written as   functions instead of a local stateful `JWT` instance
    - `token` param in `decode()` is renamed `compact`
    - `JWT` methods now always return a `JWSToken`

*Misc*

- **(breaking)** :boom: Refactoring of exception handling ([#40])
    - base exception is now `SuperJWTError`
    - improved exceptions hierarchy

## v0.3.0 (2025-12-30)

### New (✨)

*JWT & Validation*

- Validate claims or headers with custom pydantic models for `decode()` ([#34])
- New exception `AlgorithmMismatchError` is raised during decoding when `'alg'` is valid but not declared as processable by the JWS instance ([#31])
- Expired token now raises `TokenExpiredError` upon claims validation ([#24])

### Changes (♻️)

*JWT & Validation*

- **(breaking)** :boom: Refactoring of claims and headers validation ([#34])
    - `encode()` new validation default behavior:
        - when `claims` is passed as a pydantic instance, validate against it automatically
        - when `claims` is passed as a dict or empty, no automatic validation
        - when `headers` (optional) is passed as a pydantic instance, validate against itautomatically
        - when `headers` (optional) is passed as a dict, validate against `JOSEHeader`
    - `decode()` new validation default behavior:
        - no automatic validation for claims by default
        - headers are automatically validated against `JOSEHeader`
    - claims & headers default validation can be overridden by passing a pydantic model to the validation params in `encode()` / `decode()`
- **(breaking)** :boom: Refactoring of `JWTClaims` pydantic model ([#17])
    - defaulting with no `'iat'` set
    - `with_issued_at()` method added

## v0.2.0 (2025-12-27)

### Changes (♻️)

*JWT & Validation*

- State, data integrity and consistency of JWT and JWS instances improved ([#15])
- b64=false in header will raise an `InvalidHeaderError` as this is not a supported feature ([#13])
- **(breaking)** :boom: `SecondDatetime` renamed to `JWTDatetime` ([#6])
- Better tests for datetime claims

*Misc*

- Add compatibility for python 3.10 & 3.11, was working only for python 3.12-3.14 previously

### Fixes (🐛)

*JWT & Validation*

- `inspect()` now works with detached payload
- `HeadersValidationError` exception no longer throws `IndexError` ([#14])
- Validation for custom datetime claims is now working properly ([#7])

## v0.1.0 (2025-12-08)

### New (✨)

*Algorithm & Key*

- HMAC with SHA256/384/512 signature

*JWT & Validation*

- JWT/JWS encode + decode + inspect features
- Automatic claims validation with Pydantic
- Custom claims definition with Pydantic

*Misc*

- CI (tests, linter, release)


[#113]: https://github.com/ixunio/superjwt/issues/113
[#100]: https://github.com/ixunio/superjwt/issues/100
[#99]: https://github.com/ixunio/superjwt/issues/99
[#97]: https://github.com/ixunio/superjwt/issues/97
[#98]: https://github.com/ixunio/superjwt/issues/98
[#96]: https://github.com/ixunio/superjwt/issues/96
[#94]: https://github.com/ixunio/superjwt/issues/94
[#91]: https://github.com/ixunio/superjwt/issues/91
[#84]: https://github.com/ixunio/superjwt/issues/84
[#83]: https://github.com/ixunio/superjwt/issues/83
[#82]: https://github.com/ixunio/superjwt/issues/82
[#80]: https://github.com/ixunio/superjwt/issues/80
[#75]: https://github.com/ixunio/superjwt/issues/75
[#72]: https://github.com/ixunio/superjwt/issues/72
[#71]: https://github.com/ixunio/superjwt/issues/71
[#70]: https://github.com/ixunio/superjwt/issues/70
[#69]: https://github.com/ixunio/superjwt/issues/69
[#68]: https://github.com/ixunio/superjwt/issues/68
[#67]: https://github.com/ixunio/superjwt/issues/67
[#62]: https://github.com/ixunio/superjwt/issues/62
[#57]: https://github.com/ixunio/superjwt/issues/57
[#55]: https://github.com/ixunio/superjwt/issues/55
[#53]: https://github.com/ixunio/superjwt/issues/53
[#51]: https://github.com/ixunio/superjwt/issues/51
[#49]: https://github.com/ixunio/superjwt/issues/49
[#47]: https://github.com/ixunio/superjwt/issues/47
[#44]: https://github.com/ixunio/superjwt/issues/44
[#42]: https://github.com/ixunio/superjwt/issues/42
[#41]: https://github.com/ixunio/superjwt/issues/41
[#40]: https://github.com/ixunio/superjwt/issues/40
[#39]: https://github.com/ixunio/superjwt/issues/39
[#34]: https://github.com/ixunio/superjwt/issues/34
[#31]: https://github.com/ixunio/superjwt/issues/31
[#24]: https://github.com/ixunio/superjwt/issues/24
[#17]: https://github.com/ixunio/superjwt/issues/17
[#15]: https://github.com/ixunio/superjwt/issues/15
[#14]: https://github.com/ixunio/superjwt/issues/14
[#13]: https://github.com/ixunio/superjwt/issues/13
[#7]: https://github.com/ixunio/superjwt/issues/7
[#6]: https://github.com/ixunio/superjwt/issues/6
