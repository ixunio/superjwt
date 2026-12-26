import os
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from superjwt import Alg, JWTClaims, JWTDatetimeInt, decode, encode
from superjwt.exceptions import InvalidTokenError


SECRET_KEY = os.environ["SECRET_KEY"]

app = FastAPI()
bearer_token = OAuth2PasswordBearer(tokenUrl="login")


class UserClaims(JWTClaims):
    sub: str
    exp: JWTDatetimeInt


@app.post("/login")
def login(form: Annotated[OAuth2PasswordRequestForm, Depends()]) -> dict[str, str]:
    # replace this with your own users, and only keep a hash of their passwords
    if (form.username, form.password) != ("john", "demo"):
        raise HTTPException(401, "Wrong username or password")
    claims = JWTClaims(sub=form.username).with_expiration(minutes=15)
    token = encode(claims, SECRET_KEY, Alg.HS256).decode()
    return {"access_token": token, "token_type": "bearer"}


def get_claims(token: Annotated[str, Depends(bearer_token)]) -> UserClaims:
    try:
        return decode(token, SECRET_KEY, Alg.HS256, validation=UserClaims)
    except InvalidTokenError:
        headers = {"WWW-Authenticate": "Bearer"}
        raise HTTPException(401, "Invalid token", headers) from None


@app.get("/me")
def me(claims: Annotated[UserClaims, Depends(get_claims)]) -> dict[str, str]:
    return {"username": claims.sub}
