import os

from aiohttp import web
from superjwt import Alg, JWTClaims, JWTDatetimeInt, decode, encode
from superjwt.exceptions import InvalidTokenError


SECRET_KEY = os.environ["SECRET_KEY"]

routes = web.RouteTableDef()


class UserClaims(JWTClaims):
    sub: str
    exp: JWTDatetimeInt


@routes.post("/login")
async def login(request: web.Request) -> web.Response:
    form = await request.post()
    username, password = str(form.get("username")), str(form.get("password"))
    # replace this with your own users, and only keep a hash of their passwords
    if (username, password) != ("john", "demo"):
        raise web.HTTPUnauthorized(text="Wrong username or password")
    claims = JWTClaims(sub=username).with_expiration(minutes=15)
    token = encode(claims, SECRET_KEY, Alg.HS256).decode()
    return web.json_response({"access_token": token, "token_type": "bearer"})


def get_claims(request: web.Request) -> UserClaims:
    challenge = {"WWW-Authenticate": "Bearer"}
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        raise web.HTTPUnauthorized(text="Token required", headers=challenge)
    try:
        return decode(token, SECRET_KEY, Alg.HS256, validation=UserClaims)
    except InvalidTokenError:
        raise web.HTTPUnauthorized(text="Invalid token", headers=challenge) from None


@routes.get("/me")
async def me(request: web.Request) -> web.Response:
    claims = get_claims(request)
    return web.json_response({"username": claims.sub})


app = web.Application()
app.add_routes(routes)

if __name__ == "__main__":
    web.run_app(app, port=8000)
