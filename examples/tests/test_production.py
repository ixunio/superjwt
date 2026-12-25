"""The production examples all do the same thing, so they pass the same tests."""

import pytest
from superjwt import Alg

import access_tokens
from conftest import provider_key
from provider import Provider, make_key, make_token
from servers import Client


EXAMPLES = [
    "aiohttp_production",
    "django_production",
    "django_rest_production",
    "fastapi_production",
    "flask_production",
    "starlette_production",
    "werkzeug_production",
]
NO_SIGNATURE = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJqb2huIiwiZXhwIjo5OTk5OTk5OTk5fQ."

pytestmark = pytest.mark.parametrize("client", EXAMPLES, indirect=True)


def test_public_page(client: Client, provider: Provider) -> None:
    response = client.get("/health")
    assert (response.status, response.json()) == (200, {"status": "ok"})
    assert provider.downloads == 0


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER"])
def test_token_accepted(client: Client, provider: Provider, scheme: str) -> None:
    token = make_token(provider_key)
    response = client.send("GET", "/orders", Authorization=f"{scheme} {token}")
    assert (response.status, response.json()) == (200, {"user": "john"})


@pytest.mark.parametrize(
    "header", [None, "", "Bearer", "Bearer ", "Basic am9objpkZW1v"]
)
def test_no_token(client: Client, provider: Provider, header: str | None) -> None:
    headers = {} if header is None else {"Authorization": header}
    response = client.send("GET", "/orders", **headers)
    assert response.status == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert provider.downloads == 0


@pytest.mark.parametrize(
    "token",
    [
        pytest.param("not-a-token", id="malformed"),
        pytest.param(NO_SIGNATURE, id="no signature"),
        pytest.param(make_token(make_key()), id="unknown key"),
        pytest.param(make_token(provider_key, exp=1), id="expired"),
        pytest.param(
            make_token(provider_key, aud="https://other.com"), id="audience"
        ),
        pytest.param(make_token(provider_key) + "é", id="not ASCII"),
    ],
)
def test_token_refused(client: Client, provider: Provider, token: str) -> None:
    response = client.get("/orders", token)
    assert response.status == 401
    assert response.headers["www-authenticate"] == 'Bearer error="invalid_token"'
    assert response.json() == {"detail": "Invalid token"}


@pytest.mark.parametrize("scope", [None, "", "orders", "orders:read-all profile"])
def test_scope_refused(client: Client, provider: Provider, scope: str | None) -> None:
    response = client.get("/orders", make_token(provider_key, scope=scope))
    assert response.status == 403
    challenge = 'Bearer error="insufficient_scope", scope="orders:read"'
    assert response.headers["www-authenticate"] == challenge
    assert response.json() == {"detail": "Not allowed"}


def test_provider_down(
    client: Client, provider: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(access_tokens.ProviderKeys, "PAUSE_AFTER_ERROR", 0)
    provider.status = 500
    response = client.get("/orders", make_token(provider_key))
    assert response.status == 503
    assert "www-authenticate" not in response.headers
    assert client.get("/health").status == 200

    provider.status = 200
    assert client.get("/orders", make_token(provider_key)).status == 200


def test_provider_down_says_when_to_retry(client: Client, provider: Provider) -> None:
    provider.status = 500
    response = client.get("/orders", make_token(provider_key))
    assert response.headers["retry-after"] == "5"


def test_token_of_sign_tokens(client: Client, provider: Provider) -> None:
    import sign_tokens

    provider.publish(*sign_tokens.published_keys)
    token = sign_tokens.make_access_token("jane", "orders:read")
    response = client.get("/orders", token)
    assert (response.status, response.json()) == (200, {"user": "jane"})
    assert Alg.ES384 in access_tokens.ALGORITHMS
