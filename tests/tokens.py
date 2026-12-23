"""Tokens as another JWT library would write them, whatever they contain."""

import hashlib
import hmac
import json
import time
from typing import Any

from superjwt import Alg, Validation, decode
from superjwt.keys import Key
from superjwt.utils import urlsafe_b64encode


SECRET_KEY = "test-secret-key-32-bytes-long!!!"
HEADERS = {"alg": "HS256", "typ": "JWT"}

NOW = int(time.time())
DAY = 24 * 3600
YESTERDAY = NOW - DAY
TOMORROW = NOW + DAY


def forge(
    payload: Any = b"{}",
    headers: Any = HEADERS,
    key: Key | str | bytes = SECRET_KEY,
    algorithm: Alg = Alg.HS256,
) -> bytes:
    """Sign bytes or a text as they are, or anything else as JSON. The key signs with the
    algorithm of SuperJWT, while a secret given as text or bytes does it without its code."""
    parts = []
    for part in (headers, payload):
        if not isinstance(part, (str, bytes)):
            part = json.dumps(part, separators=(",", ":"), ensure_ascii=False)
        parts.append(part if isinstance(part, bytes) else part.encode())
    signing_input = b".".join(urlsafe_b64encode(part) for part in parts)
    if isinstance(key, Key):
        signature = algorithm.get_instance().sign(signing_input, key)
    else:
        secret = key if isinstance(key, bytes) else key.encode()
        signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return signing_input + b"." + urlsafe_b64encode(signature)


def read(token: bytes, validation: Any = Validation.DEFAULT, **options: Any) -> Any:
    return decode(token, SECRET_KEY, Alg.HS256, validation=validation, **options)
