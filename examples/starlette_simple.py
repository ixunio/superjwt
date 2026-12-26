import os

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from superjwt import Alg, JWTClaims, JWTDatetimeInt, decode, encode
from superjwt.exceptions import InvalidTokenError


SECRET_KEY = os.environ["SECRET_KEY"]


class UserClaims(JWTClaims):
    sub: str
    exp: JWTDatetimeInt


async def login(request: Request) -> JSONResponse:
    async with request.form() as form:
        username, password = str(form.get("username")), str(form.get("password"))
    # replace this with your own users, and only keep a hash of their passwords
    if (username, password) != ("john", "demo"):
        raise HTTPException(401, "Wrong username or password")
    claims = JWTClaims(sub=username).with_expiration(minutes=15)
    token = encode(claims, SECRET_KEY, Alg.HS256).decode()
    return JSONResponse({"access_token": token, "token_type": "bearer"})


def get_claims(request: Request) -> UserClaims:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        raise HTTPException(401, "Token required", {"WWW-Authenticate": "Bearer"})
    try:
        return decode(token, SECRET_KEY, Alg.HS256, validation=UserClaims)
    except InvalidTokenError:
        headers = {"WWW-Authenticate": "Bearer"}
        raise HTTPException(401, "Invalid token", headers) from None


async def me(request: Request) -> JSONResponse:
    claims = get_claims(request)
    return JSONResponse({"username": claims.sub})


app = Starlette(
    routes=[
        Route("/login", login, methods=["POST"]),
        Route("/me", me),
    ]
)
