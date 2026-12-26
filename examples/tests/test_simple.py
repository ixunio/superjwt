"""The simple examples all do the same thing, so they pass the same tests."""

import os

import pytest
from superjwt import Alg

from provider import make_token
from servers import Client


EXAMPLES = [
    "aiohttp_simple",
    "django_simple",
    "fastapi_simple",
    "flask_simple",
    "starlette_simple",
    "werkzeug_simple",
]
SECRET_KEY = os.environ["SECRET_KEY"]
NO_SIGNATURE = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJqb2huIiwiZXhwIjo5OTk5OTk5OTk5fQ."

pytestmark = pytest.mark.parametrize("client", EXAMPLES, indirect=True)


def test_login_then_read(client: Client) -> None:
    login = client.login("john", "demo")
    assert login.status == 200
    assert login.json()["token_type"] == "bearer"

    token = login.json()["access_token"]
    response = client.get("/me", token)
    assert (response.status, response.json()) == (200, {"username": "john"})
    # the name of the scheme can be in any case
    response = client.send("GET", "/me", Authorization=f"bearer {token}")
    assert response.status == 200


@pytest.mark.parametrize(
    "username, password", [("john", "wrong"), ("jane", "demo"), ("", "")]
)
def test_login_refused(client: Client, username: str, password: str) -> None:
    response = client.login(username, password)
    assert response.status in (400, 401, 422)
    assert "access_token" not in response.text


def test_login_without_form(client: Client) -> None:
    response = client.send("POST", "/login")
    assert response.status in (400, 401, 422)


@pytest.mark.parametrize(
    "header", [None, "", "Bearer", "Bearer ", "Basic am9objpkZW1v"]
)
def test_no_token(client: Client, header: str | None) -> None:
    headers = {} if header is None else {"Authorization": header}
    response = client.send("GET", "/me", **headers)
    assert response.status == 401
    assert response.headers["www-authenticate"].startswith("Bearer")


@pytest.mark.parametrize(
    "token",
    [
        pytest.param("not-a-token", id="malformed"),
        pytest.param(NO_SIGNATURE, id="no signature"),
        pytest.param(make_token("x" * 64, Alg.HS256), id="other secret"),
        pytest.param(make_token(SECRET_KEY, Alg.HS512), id="other algorithm"),
        pytest.param(make_token(SECRET_KEY, Alg.HS256, exp=1), id="expired"),
        pytest.param(make_token(SECRET_KEY, Alg.HS256, exp=None), id="no expiration"),
        pytest.param(make_token(SECRET_KEY, Alg.HS256, sub=None), id="no user"),
        pytest.param(make_token(SECRET_KEY, Alg.HS256) + "é", id="not ASCII"),
    ],
)
def test_token_refused(client: Client, token: str) -> None:
    response = client.get("/me", token)
    assert response.status == 401
    assert response.headers["www-authenticate"].startswith("Bearer")
    assert "john" not in response.text
    assert token not in response.text
