# Test vectors

- `rfc_keys.json`: the example keys, tokens and thumbprints of RFC 7515, RFC 7517, RFC 7638 and RFC 8037.
- `wycheproof_json_web_signature.json` and `wycheproof_json_web_key.json`: copies of
  `testvectors_v1/json_web_signature_test.json` and `testvectors_v1/json_web_key_test.json` from
  [Project Wycheproof](https://github.com/C2SP/wycheproof) at the commit
  `cb2308fa39a7451e03405ef4796d62dc9924d82d`, unchanged, under the Apache License 2.0.
- `ml_dsa_jose.json`: a copy of `vectors/mldsa-jose.json` from
  [jose-pq-interop](https://github.com/CipherraAI/jose-pq-interop) at the commit
  `9ed1512dd3f1e4e54dd91d09463232e2c28f5b41` (version 1.1.0), unchanged, under CC0 1.0. It has the
  examples of RFC 9964.
- `openssl_ml_dsa_44.pem` and `openssl_ml_dsa_44_seed.pem`: a key made by OpenSSL 3.5 for these
  tests, in its default form and with its seed only.
