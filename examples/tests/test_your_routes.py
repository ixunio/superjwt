"""Test your routes with real tokens, which a key of the tests signs."""

import time

import pytest
from superjwt import Alg, ECKey, KeySet, encode

import access_tokens
from flask_production import app


test_key = ECKey.generate("P-384")
test_key.kid = "tests"


@pytest.fixture(autouse=True)
def provider_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Trust the key of the tests, instead of the ones of the provider."""
    monkeypatch.setattr(access_tokens, "provider_keys", KeySet([test_key]))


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
