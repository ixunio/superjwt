✅ **Do**

&#x22D9; **Always** verify a token with `decode()` in production, and give it the algorithm that you expect.

&#x22D9; Set an **expiration time** to limit token lifetime, see [Set Token Expiration](user-guide.md#set-expiration-exp).

&#x22D9; Use **appropriate** keys for a specific algorithm, see [Generate Keys](algorithms.md#how-to-generate-keys).

&#x22D9; Check the **issuer** and the **audience** when a key signs tokens for several applications: a token made for another one is accepted otherwise, see [Check the Issuer and the Audience](user-guide.md#check-the-issuer-and-the-audience).

&#x22D9; **Validate** your claims by using JWT Pydantic models, see [Custom Validation](user-guide.md#custom-models).

&#x22D9; Catch `InvalidTokenError` to refuse a token, see [Error Handling](error-handling.md#invalidtokenerror).

&#x22D9; Start from a **complete example** to protect a web application, see [FastAPI, Flask, Django and others](integrations/index.md).

&#x22D9; **Revoke** a token by its `'jti'` claim, not by the text of the token. With an ECDSA algorithm (ES256, ES384...), anyone can write a second valid signature from the first one.

&#x22D9; Keep **secrets secure** by storing them in secret management systems / environment variables.

---

❌ **Don't**

&#x22D9; Don't store sensitive data in a token. It is not encrypted: anyone who has it can read it.

&#x22D9; Don't share or reuse secret keys across environments.

&#x22D9; Never use data from `inspect()` in production as it bypasses signature verification.

&#x22D9; Never choose the algorithm, the key or the address of a key from what a token says.
