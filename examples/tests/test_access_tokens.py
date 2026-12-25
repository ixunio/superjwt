"""What access_tokens.py does, without a framework: the claims, and the renewal of keys."""

import hashlib
import hmac
import logging
import time
from base64 import urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any

import pytest
from superjwt import Alg, KeySet, decode_with_key_set

import access_tokens
import sign_tokens
from access_tokens import AccessError, ProviderKeys, check_access, check_token
from conftest import provider_key
from provider import AUDIENCE, ISSUER, Provider, make_key, make_token


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(
        access_tokens, "time", SimpleNamespace(monotonic=clock.monotonic)
    )
    return clock


def get_status(token: str) -> int:
    try:
        check_token(token)
    except AccessError as error:
        return error.status
    return 200


# The claims


@pytest.mark.parametrize(
    "claims",
    [
        {"aud": [AUDIENCE]},
        {"aud": ["https://other.com", AUDIENCE]},
        {"client_id": "my-website"},
        {"other": {"any": "thing"}},
    ],
)
def test_claims_accepted(provider: Provider, claims: dict[str, Any]) -> None:
    assert check_token(make_token(provider_key, **claims)).sub == "john"


def test_access_token_type_accepted(provider: Provider) -> None:
    assert check_token(make_token(provider_key, typ="at+jwt")).sub == "john"


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": None},
        {"iss": "https://other.com/"},
        {"iss": ISSUER.removesuffix("/")},
        {"iss": ISSUER.upper()},
        {"iss": [ISSUER]},
        {"aud": None},
        {"aud": ""},
        {"aud": []},
        {"aud": AUDIENCE + "/other"},
        {"aud": [AUDIENCE + "/other"]},
        {"aud": {AUDIENCE: True}},
        {"sub": None},
        {"sub": 12},
        {"exp": None},
        {"exp": 1},
        {"nbf": int(time.time()) + 3600},
        {"scope": {"orders:read": True}},
        {"scope": [["orders:read"]]},
    ],
)
def test_claims_refused(provider: Provider, claims: dict[str, Any]) -> None:
    assert get_status(make_token(provider_key, **claims)) == 401


def test_public_key_is_not_a_secret(provider: Provider) -> None:
    """Anyone can sign with HMAC and the text of the public key."""
    signed, _, _ = make_token("x" * 64, Alg.HS256).rpartition(".")
    # by hand, because SuperJWT refuses this secret
    signature = hmac.digest(
        provider_key.export_public_key_pem(), signed.encode(), hashlib.sha256
    )
    text = urlsafe_b64encode(signature).rstrip(b"=").decode()
    assert get_status(f"{signed}.{text}") == 401


@pytest.mark.parametrize(
    "claims",
    [
        {"scope": "profile orders:read"},
        {"scope": None, "scp": "profile orders:read"},  # Microsoft Entra ID
        {"scope": None, "scp": ["profile", "orders:read"]},  # Okta
    ],
)
def test_scope_of_each_provider(provider: Provider, claims: dict[str, Any]) -> None:
    header = f"Bearer {make_token(provider_key, **claims)}"
    assert check_access(header, "orders:read").scopes == ["profile", "orders:read"]


@pytest.mark.parametrize("name", ["client_id", "azp", "cid"])
def test_client_of_each_provider(provider: Provider, name: str) -> None:
    client: dict[str, Any] = {name: "my-website"}
    token = make_token(provider_key, **client)
    assert check_token(token).client_id == "my-website"


@pytest.mark.parametrize(
    "scope", ["orders:read-all", ["orders:read-all"], ["a orders:read"]]
)
def test_scope_is_a_whole_word(provider: Provider, scope: str | list[str]) -> None:
    header = f"Bearer {make_token(provider_key, scope=scope)}"
    with pytest.raises(AccessError) as refused:
        check_access(header, "orders:read")
    assert refused.value.status == 403


def test_logs(provider: Provider, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    token = make_token(provider_key, aud="https://private.example.com")
    assert get_status(token) == 401
    assert "token is for another application" in caplog.text
    assert "private" not in caplog.text
    assert token.split(".")[2] not in caplog.text


# The keys of the provider


def test_keys_are_downloaded_once(provider: Provider) -> None:
    provider.delay = 0.2
    token = make_token(provider_key)
    with ThreadPoolExecutor(20) as pool:
        assert set(pool.map(get_status, [token] * 40)) == {200}
    assert provider.downloads == 1


def test_new_key(provider: Provider, clock: Clock) -> None:
    assert get_status(make_token(provider_key)) == 200
    new_key = make_key()
    provider.publish(provider_key, new_key)

    # the last download is too recent
    assert get_status(make_token(new_key)) == 401
    assert provider.downloads == 1

    clock.now += ProviderKeys.PAUSE
    assert get_status(make_token(new_key)) == 200
    assert get_status(make_token(provider_key)) == 200
    assert provider.downloads == 2


def test_unknown_keys_do_not_flood_the_provider(
    provider: Provider, clock: Clock
) -> None:
    token = make_token(make_key())
    assert get_status(token) == 401
    clock.now += ProviderKeys.PAUSE
    with ThreadPoolExecutor(20) as pool:
        assert set(pool.map(get_status, [token] * 40)) == {401}
    assert provider.downloads == 2


def test_removed_key(provider: Provider, clock: Clock) -> None:
    assert get_status(make_token(provider_key)) == 200
    provider.publish(make_key())
    clock.now += ProviderKeys.RENEW_AFTER - 1
    assert get_status(make_token(provider_key)) == 200
    clock.now += 1
    assert get_status(make_token(provider_key)) == 401


def test_renewal_does_not_block_the_others(provider: Provider, clock: Clock) -> None:
    token = make_token(provider_key)
    assert get_status(token) == 200
    clock.now += ProviderKeys.RENEW_AFTER
    provider.delay = 1.0
    with ThreadPoolExecutor(1) as pool:
        renewal = pool.submit(get_status, token)
        while provider.downloads == 1:
            time.sleep(0.01)
        start = time.perf_counter()
        assert get_status(token) == 200
        assert time.perf_counter() - start < 0.5
        assert renewal.result() == 200
    assert provider.downloads == 2


@pytest.mark.parametrize(
    "answer", [b"", b"<html>", b"{}", b'{"keys": []}', b"[" * 9999]
)
def test_provider_with_errors(
    provider: Provider, clock: Clock, answer: bytes
) -> None:
    provider.document = answer
    assert get_status(make_token(provider_key)) == 503

    # one download, then a pause
    assert get_status(make_token(provider_key)) == 503
    assert provider.downloads == 1

    provider.reset()
    clock.now += ProviderKeys.PAUSE_AFTER_ERROR
    assert get_status(make_token(provider_key)) == 200


def test_keys_are_kept_while_the_provider_is_down(
    provider: Provider, clock: Clock
) -> None:
    token = make_token(provider_key)
    assert get_status(token) == 200
    provider.status = 503
    clock.now += ProviderKeys.KEEP_FOR - 1
    assert get_status(token) == 200
    assert get_status(make_token(make_key())) == 401
    clock.now += ProviderKeys.PAUSE_AFTER_ERROR
    assert get_status(token) == 503


def test_nobody_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    keys = ProviderKeys("http://127.0.0.1:1/keys.json", ["RS256"])
    monkeypatch.setattr(access_tokens, "provider_keys", keys)
    assert get_status(make_token(provider_key)) == 503


# sign_tokens.py


def test_sign_tokens(provider: Provider) -> None:
    provider.publish(*sign_tokens.published_keys)
    claims = check_token(sign_tokens.make_access_token("jane", "orders:read"))
    assert (claims.iss, claims.sub, claims.aud) == (ISSUER, "jane", AUDIENCE)
    assert claims.scope == "orders:read"
    assert claims.iat is not None
    assert (claims.exp - claims.iat).total_seconds() == 900


def test_published_keys() -> None:
    jwks = sign_tokens.get_jwks()
    assert len(jwks["keys"]) == 2
    for key in jwks["keys"]:
        assert key["alg"] == "ES384"
        assert key["kid"]
        assert "d" not in key
    assert len(KeySet.from_jwks(jwks, [Alg.ES384])) == 2


def test_tokens_have_different_ids() -> None:
    def get_id() -> str | None:
        token = sign_tokens.make_access_token("jane", "")
        return decode_with_key_set(token, sign_tokens.published_keys).jti

    assert get_id() != get_id()
