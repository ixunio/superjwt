"""Test your routes with real tokens, which a key of the tests signs."""

import json
import time
from pathlib import Path

import pytest
from superjwt import Alg, ECKey, KeySet, encode

import access_tokens
from flask_production import app


test_key = ECKey.generate("P-384")
test_key.kid = "tests"


@pytest.fixture(autouse=True)
def provider(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Read the public key of the tests in a file, instead of a download."""
    file = tmp_path / "jwks.json"
    file.write_text(json.dumps(KeySet([test_key]).to_jwks()))
    keys = access_tokens.ProviderKeys(file.as_uri(), ["ES384"])
    monkeypatch.setattr(access_tokens, "provider_keys", keys)


def get_orders(scope: str) -> int:
    claims = {
        "iss": access_tokens.ISSUER,
        "sub": "john",
        "aud": access_tokens.AUDIENCE,
        "exp": int(time.time()) + 60,
        "scope": scope,
    }
    token = encode(claims, test_key, Alg.ES384).decode()
    headers = {"Authorization": f"Bearer {token}"}
    return app.test_client().get("/orders", headers=headers).status_code


def test_orders() -> None:
    assert get_orders("orders:read") == 200


def test_orders_need_a_scope() -> None:
    assert get_orders("profile") == 403
