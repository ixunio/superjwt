import os

from flask import Flask, request
from superjwt import Alg, JWTClaims, JWTDatetimeInt, decode, encode
from superjwt.exceptions import InvalidTokenError
from werkzeug.datastructures import WWWAuthenticate
from werkzeug.exceptions import Unauthorized


SECRET_KEY = os.environ["SECRET_KEY"]

app = Flask(__name__)


class UserClaims(JWTClaims):
    sub: str
    exp: JWTDatetimeInt


@app.post("/login")
def login() -> dict[str, str]:
    username, password = request.form["username"], request.form["password"]
    # replace this with your own users, and only keep a hash of their passwords
    if (username, password) != ("john", "demo"):
        raise Unauthorized("Wrong username or password")
    claims = JWTClaims(sub=username).with_expiration(minutes=15)
    token = encode(claims, SECRET_KEY, Alg.HS256).decode()
    return {"access_token": token, "token_type": "bearer"}


def get_claims() -> UserClaims:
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


@app.get("/me")
def me() -> dict[str, str]:
    claims = get_claims()
    return {"username": claims.sub}
