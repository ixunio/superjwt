from django.conf import settings
from django.http import HttpRequest, JsonResponse
from django.urls import path
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from superjwt import Alg, JWTClaims, JWTDatetimeInt, decode, encode
from superjwt.exceptions import InvalidTokenError


class UserClaims(JWTClaims):
    sub: str
    exp: JWTDatetimeInt


@csrf_exempt  # the token is not in a cookie, so another website cannot use it
@require_POST
def login(request: HttpRequest) -> JsonResponse:
    username, password = request.POST.get("username"), request.POST.get("password")
    # replace this with django.contrib.auth.authenticate()
    if (username, password) != ("john", "demo"):
        return JsonResponse({"detail": "Wrong username or password"}, status=401)
    claims = JWTClaims(sub=username).with_expiration(minutes=15)
    token = encode(claims, settings.JWT_SECRET_KEY, Alg.HS256).decode()
    return JsonResponse({"access_token": token, "token_type": "bearer"})


@require_GET
def me(request: HttpRequest) -> JsonResponse:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    try:
        if scheme.lower() != "bearer":
            raise InvalidTokenError("Token required")
        claims = decode(
            token, settings.JWT_SECRET_KEY, Alg.HS256, validation=UserClaims
        )
    except InvalidTokenError:
        return JsonResponse(
            {"detail": "Invalid token"},
            status=401,
            headers={"WWW-Authenticate": "Bearer"},
        )
    return JsonResponse({"username": claims.sub})


urlpatterns = [
    path("login", login),
    path("me", me),
]
