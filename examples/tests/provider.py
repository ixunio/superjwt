"""An identity provider for the tests: it publishes keys, and signs tokens."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from superjwt import Alg, Key, KeySet, RSAKey, Validation, encode, jwk_thumbprint


ISSUER = "https://login.example.com/"
AUDIENCE = "https://api.example.com"


def make_key() -> RSAKey:
    key = RSAKey.generate()
    key.alg = Alg.RS256.value
    key.kid = jwk_thumbprint(key)
    return key


def make_token(
    key: Key | str, alg: Alg = Alg.RS256, typ: str = "JWT", **claims: object
) -> str:
    """Sign a good token, except for the claims that are given: None removes a claim."""
    now = int(time.time())
    good_claims = {
        "iss": ISSUER,
        "sub": "john",
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + 300,
        "scope": "profile orders:read",
    }
    content = {k: v for k, v in (good_claims | claims).items() if v is not None}
    token = encode(
        content,
        key,
        alg,
        headers={"alg": alg, "typ": typ},
        validation=Validation.DISABLE,
    )
    return token.decode()


class Provider:
    def __init__(self, *keys: Key) -> None:
        self.first_keys = keys
        self.reset()

        provider = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                provider.downloads += 1
                time.sleep(provider.delay)
                self.send_response(provider.status)
                self.end_headers()
                self.wfile.write(provider.document)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/keys.json"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def reset(self) -> None:
        self.downloads = 0
        self.delay = 0.0
        self.status = 200
        self.publish(*self.first_keys)

    def publish(self, *keys: Key) -> None:
        self.document = json.dumps(KeySet(keys).to_jwks()).encode()
