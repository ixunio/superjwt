---
title: Sign Your Own JWTs With Key Rotation in Python
description: Write your own login service in Python. Sign JWT access tokens with ES384, publish a JWKS, replace a signing key without logging users out, use refresh tokens.
---

# Sign Your Own JWTs With Key Rotation in Python

If you have several applications and no identity provider, write a small login service. It is the only one with the private key. The other applications download the public key from it, and verify the tokens with [`access_tokens.py`](production.md#the-code), as they would for Auth0 or Okta.

For a single application, this is more than you need: see the simple example of [your framework](index.md#choose-your-framework).

## The Code

```python title="sign_tokens.py"
--8<-- "sign_tokens.py"
```

Make the private key once, and keep it with your other secrets:

```bash
openssl ecparam -name secp384r1 -genkey -noout -out signing-key.pem

export SIGNING_KEY_FILE=signing-key.pem
export AUTH_ISSUER=https://login.example.com/
export AUTH_AUDIENCE=https://api.example.com
```

Then use its two functions in your login service:

- **`make_access_token()`**, when a user has just logged in. The token is valid for 15 minutes.
- **`get_jwks()`**, in a public route such as `/.well-known/jwks.json`. Return its result as JSON. It only has the public keys.

In the applications that verify the tokens, `AUTH_JWKS_URL` is the address of this route, and `AUTH_ALGORITHMS` is `ES384`.

## Replace the Signing Key

Change the key from time to time, for instance every year. If you follow this order, no user has to log in again:

1. **Make a new key**, and extract its public part:

    ```bash
    openssl ecparam -name secp384r1 -genkey -noout -out new-key.pem
    openssl pkey -in new-key.pem -pubout -out new-key.pub.pem
    ```

2. **Publish it before you use it.** Add `new-key.pub.pem` to `OTHER_PUBLIC_KEY_FILES`, a list of files separated by spaces, then wait for 10 minutes, so that every application has it.
3. **Sign with it.** Put `new-key.pem` in `SIGNING_KEY_FILE`, and the public part of the former key in `OTHER_PUBLIC_KEY_FILES`.
4. **Remove the former key** when its last token has expired, here after 15 minutes.

/// warning | If a private key is stolen
Do not wait: sign with a new key, and stop publishing the stolen one. Then restart your applications, so that they refuse its tokens at once. Without a restart they do so after 10 minutes, but only if they can reach your login service: otherwise they keep the keys that they have, for up to one day.
///

## Keep Users Logged In With Refresh Tokens

You cannot take back an access token before it expires. This is why it is short. To give the next one without asking for the password again, use a **refresh token**.

It does not need to be a JWT, because only your login service reads it:

1. When a user logs in, make it with `secrets.token_urlsafe(32)`. In your database, only store its SHA-256 hash, with the user and an expiration date.
2. When the client sends it, answer with a new access token **and** a new refresh token. Mark the former one as used.
3. If a refresh token that was already used comes back, someone may have stolen it. Delete all the refresh tokens of this login, and the user has to log in again.
4. Delete them too when the user logs out or changes the password.

## Next Steps

- [Verify these tokens](production.md) in your applications
- [Choose a signing algorithm](../jwt/signing-algorithms.md), and why `ES384` is a good one
- [Learn more about key sets](../algorithms.md#key-sets-and-key-rotation)
