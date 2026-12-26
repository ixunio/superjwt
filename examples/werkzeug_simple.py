import json
import os

from superjwt import Alg, JWTClaims, JWTDatetimeInt, decode, encode
from superjwt.exceptions import InvalidTokenError
from werkzeug import Request, Response
from werkzeug.datastructures import WWWAuthenticate
from werkzeug.exceptions import NotFound, Unauthorized


SECRET_KEY = os.environ["SECRET_KEY"]


class UserClaims(JWTClaims):
    sub: str
    exp: JWTDatetimeInt


def login(request: Request) -> dict[str, str]:
    username, password = request.form["username"], request.form["password"]
    # replace this with your own users, and only keep a hash of their passwords
    if (username, password) != ("john", "demo"):
        raise Unauthorized("Wrong username or password")
    claims = JWTClaims(sub=username).with_expiration(minutes=15)
    token = encode(claims, SECRET_KEY, Alg.HS256).decode()
    return {"access_token": token, "token_type": "bearer"}


def get_claims(request: Request) -> UserClaims:
    challenge = WWWAuthenticate("bearer")
    authorization = request.authorization
    if authorization is None or not authorization.token:
        raise Unauthorized("Token required", www_authenticate=challenge)
    try:
        return decode(
            authorization.token, SECRET_KEY, Alg.HS256, validation=UserClaims
        )
    except InvalidTokenError:
        raise Unauthorized("Invalid token", www_authenticate=challenge) from None


def me(request: Request) -> dict[str, str]:
    claims = get_claims(request)
    return {"username": claims.sub}


@Request.application
def app(request: Request) -> Response:
    match request.method, request.path:
        case "POST", "/login":
            body = login(request)
        case "GET", "/me":
            body = me(request)
        case _:
            raise NotFound
    return Response(json.dumps(body), mimetype="application/json")
