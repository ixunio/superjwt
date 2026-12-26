"""Sign the access tokens of your own users, and publish the keys that verify them."""

import os
from pathlib import Path
from typing import Any
from uuid import uuid4

from superjwt import Alg, ECKey, JWTClaims, KeySet, encode, jwk_thumbprint


ISSUER = os.environ["AUTH_ISSUER"]
AUDIENCE = os.environ["AUTH_AUDIENCE"]


class NewClaims(JWTClaims):
    scope: str


def name_key(key: ECKey) -> ECKey:
    key.kid = jwk_thumbprint(key)  # a name that never changes for the same key
    return key


# openssl ecparam -name secp384r1 -genkey -noout -out signing-key.pem
signing_key = name_key(
    ECKey.import_key(Path(os.environ["SIGNING_KEY_FILE"]).read_bytes())
)
# the public keys that you used before, or that you will use next
other_keys = [
    name_key(ECKey.import_public_key(Path(path).read_bytes()))
    for path in os.environ.get("OTHER_PUBLIC_KEY_FILES", "").split()
]
published_keys = KeySet([signing_key, *other_keys])


def make_access_token(user_id: str, scope: str) -> str:
    """Make a token for a user who has just signed in."""
    claims = NewClaims(
        iss=ISSUER, sub=user_id, aud=AUDIENCE, scope=scope, jti=str(uuid4())
    )
    claims = claims.with_issued_at().with_expiration(minutes=15)
    return encode(claims, signing_key, Alg.ES384).decode()


def get_jwks() -> dict[str, Any]:
    """The document to return at /.well-known/jwks.json. It has no private key."""
    return published_keys.to_jwks()
