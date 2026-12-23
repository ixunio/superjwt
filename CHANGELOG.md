# Changelog

## Unreleased

### New (✨)

*Algorithm & Key*

- `import_jwk()` and `export_jwk()` read and write a key as a JWK (RFC 7517), and `jwk_thumbprint()` computes its thumbprint (RFC 7638)
- A key can be limited to one algorithm with `key.alg`, or to signing or verifying with `key.key_ops`, and have a name, `key.kid`
- `KeySet` holds several keys, for key rotation or for the keys that an identity provider publishes as a JWKS, and `decode_with_key_set()` verifies a token with the one that its `'kid'` names

*JWT & Validation*

- The package has a `py.typed` marker, so type checkers use its annotations

### Changes (♻️)

*Supported Versions*

- **(breaking)** Python 3.11 or newer is required. Python 3.10 has not received security fixes since October 2026
- **(breaking)** `cryptography` 48.0.1 or newer is required, the first version whose packages contain an OpenSSL without a known vulnerability, and `pydantic` 2.11 or newer
- Python 3.15 is supported
- `typing-extensions` is no longer a dependency of SuperJWT

*JWT & Validation*

- **(breaking)** The text of `ClaimsValidationError` and `HeadersValidationError` no longer contains the values of the claims, which can be personal data, and lists ten errors at most. All of them are in the new `validation_errors` attribute. The warnings of `pydantic` that showed a value are gone too
- `encode()` writes the `'kid'` of the key in the headers, when the key has one and the headers do not
- `decode()` is typed: a type checker knows that the claims are an instance of the model given in `validation`, or of `JWTClaims`
- `nbf` can be earlier than `iat` in a token that is decoded. RFC 7519 allows it, and it is still refused by `encode()`
- **(breaking)** `decode()` raises a `TypeError` for a model with which a date would not be checked: a model that inherits from `JWTBaseModel` and declares `'exp'`, `'nbf'` or `'iat'`, or a model that reads one of them under another name
- **(breaking)** `to_json()` uses the alias of a field, as `encode()` does
- **(breaking)** `Validation.DISABLE` is the only way to disable the validation. `None` did it too, whereas `ValidationConfig(model=None)` means the default model: it now raises a `TypeError`. The option `enabled` of `ValidationConfig` is removed
- **(breaking)** The `model` of a `ValidationConfig` is always used, so the option `forward_pydantic_model` is removed. By default, `encode()` ignored this model without a word when the claims were an instance of another one
- **(breaking)** `headers_validation` takes a model or a flag of `Validation`, no longer a `ValidationConfig`, whose options are about the dates of claims
- **(breaking)** A detached payload given as an instance of a model is only used for its text. Its model, its time and its leeway replaced the default ones: give them in `validation`
- **(breaking)** `JWTClaimsModel`, an internal model, is merged into `JWTClaims`

*Algorithm & Key*

- **(breaking)** :lock: A key that is too short is refused with an `InvalidKeyError`, where it only gave a warning or nothing: an HMAC secret shorter than the hash of the algorithm (32 bytes for `HS256`, 48 for `HS384`, 64 for `HS512`), or an RSA key under 2048 bits. A key that cannot be replaced yet can be imported with `allow_weak=True`
- **(breaking)** A missing or empty key raises an `InvalidKeyError`, no longer a `ValueError`
- **(breaking)** `OctKey.generate()` refuses a size under 32 bytes. In hexadecimal, a key of 16 random bytes looked twice as long
- **(breaking)** `set_max_token_bytes()` refuses anything else than a positive number of bytes

### Fixes (🐛)

*JWT & Validation*

- Every malformed token now raises a `SuperJWTError`. A lone surrogate in `'alg'` raised `UnicodeEncodeError`, a very nested JSON could raise `RecursionError`, and headers without a usable `'alg'` raised `AttributeError` or `TypeError` when their validation was disabled
- **(breaking)** The JSON of a token is only read as UTF-8, and `NaN`, `Infinity` and a lone surrogate are refused in it
- **(breaking)** `=` is refused at the end of the segments of a token. The same token could be written in several ways, which defeats a list of revoked tokens kept by text
- **(breaking)** `ValidationConfig` without a `model` uses the default model, as documented. It used one without any check, so `ValidationConfig(leeway=0)` accepted expired tokens
- The model given in `headers_validation` is always used. It was ignored when the token had the default headers, so a model asking for a `'kid'` or another `'typ'` accepted a token without them
- A header listed in `'crit'` is accepted when your headers model declares it, which was not possible
- **(breaking)** `'crit'` is refused when it is null, repeats a name, or lists a standard header, and a header name that is repeated is refused (RFC 7515)
- **(breaking)** A model for headers must inherit from `JOSEHeader`
- **(breaking)** :lock: The claims of a detached payload are read from the text that the signature covers. They were read from what was received, so whoever sent the payload could add claims that the signature did not protect, one of which revived an expired token. `with_detached_payload` now also takes the received `bytes` or `str`, and a `dict` must have the same names in the same order as what was signed
- A detached payload with text that is not ASCII, such as `é`, could not be verified
- The signature is verified before anything is read from the payload: a wrong signature always gives a `SignatureVerificationError`, and a token without payload an `InvalidPayloadError`
- **(breaking)** :lock: A token can no longer set the time, the leeway or `allow_future_iat` with claims named `internal__now`, `internal__leeway` and `internal__allow_future_iat`. These settings are not fields of the models any more: use `ValidationConfig`, or `spoof_time()`, `set_leeway()` and `allow_future_iat()` on your own claims
- The time and the leeway given in `ValidationConfig` are also used for a claims model inside another one
- A claim named `cls` or `_fields_set` raised a `TypeError` when the validation was disabled
- **(breaking)** `ValidationConfig` refuses an option that it does not know, such as `audience=`, and a value of the wrong type. It ignored them
- **(breaking)** The leeway must be finite: with an infinite one or `NaN`, no token ever expired
- **(breaking)** Dates in a token must be numbers, as in RFC 7519. A text was accepted, and raised a `TypeError` when it had no timezone
- **(breaking)** A date given as a number is always in seconds. Above 20 billion, it was read as milliseconds: a token not valid before the year 5138 was valid since 1973
- :lock: An `alias_generator` in a claims model no longer renames the registered claims. With `to_pascal`, the model looked for `'Exp'` and an expired token was accepted
- `encode()` writes a field under its alias. It used the name in Python, so a claim was lost when a token was decoded, then encoded again
- **(breaking)** `encode()` always raises an `InvalidPayloadError` or an `InvalidHeadersError` for something that JSON does not have. It could be a `TypeError`, and `NaN` and `Infinity` in a claim were written as `null`, or as they are, depending on the model
- A headers model can have a field of a type that JSON does not have, such as a `UUID`, as a claims model can
- **(breaking)** `with_expiration()` without any duration raises a `ValueError`. It made claims that were already expired
- A date that a custom model declares with another type, such as `exp: int`, raises a `ClaimsValidationError` when it is not a finite number. A huge number raised an `OverflowError`, and an infinite one never expired
- **(breaking)** Overriding the `now` property of a claims model no longer changes the time of the checks: use `spoof_time()` or `ValidationConfig(now=...)`
- A model with a computed field wrote it twice in the token, and could not be encoded at all with `extra="forbid"`
- A claim that has the name of a field, in a token where the model reads this field under another name, no longer replaces the value of the field in `to_dict()` or when the claims are encoded again

*Algorithm & Key*

- PEM detection now matches what `cryptography` accepts (whitespace before END marker, CR-only line endings, single-line PEM): `OctKey` rejects such keys and `RSAKey`, `ECKey`, `OKPKey` accept them
- **(breaking)** `OctKey` also rejects an asymmetric key, public or private, in another format than PEM: DER, JWK and JWKS, OpenSSH security keys, OpenSSH keys after a byte order mark, spaces or `authorized_keys` options, and all of these and PEM in Base64 or UTF-16
- A PEM key with spaces before it loads with every supported version of `cryptography`
- :lock: A public key for which anyone can sign is refused: an RSA key with an exponent of 1, which old versions of `cryptography` load, and an `Ed25519` or `Ed448` key of small order, which all of them load
- `import_key()` ignored the public key when it was given with a private key and `derive_public_key=False`
- `export_public_key_pem()` works on a key that only has its private part, as documented
- Every fault of a key raises an `InvalidKeyError`. Some raised a `SuperJWTError`, and a PEM key of a type that `cryptography` does not support an `UnsupportedAlgorithm`
- The text of an error never contains the key: giving the key in the place of the algorithm showed it, and a key that is not valid UTF-8 was kept in a `UnicodeEncodeError`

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


[#100]: https://github.com/ixunio/superjwt/issues/100
[#99]: https://github.com/ixunio/superjwt/issues/99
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
