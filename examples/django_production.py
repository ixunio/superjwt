from collections.abc import Callable
from functools import wraps
from typing import Any

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.urls import path
from django.views.decorators.csrf import csrf_exempt

from access_tokens import AccessClaims, AccessError, check_access


View = Callable[..., HttpResponse]


def require(scope: str) -> Callable[[View], View]:
    """Only call a view with a token that has this scope, and give it the claims."""

    def decorator(view: View) -> View:
        @csrf_exempt  # the token is not in a cookie, so another website cannot use it
        @wraps(view)
        def checked_view(
            request: HttpRequest, *args: Any, **kwargs: Any
        ) -> HttpResponse:
            try:
                claims = check_access(request.headers.get("Authorization"), scope)
            except AccessError as error:
                return JsonResponse(
                    {"detail": error.detail},
                    status=error.status,
                    headers=error.headers,
                )
            return view(request, claims, *args, **kwargs)

        return checked_view

    return decorator


@require("orders:read")
def orders(request: HttpRequest, claims: AccessClaims) -> HttpResponse:
    return JsonResponse({"user": claims.sub})


def health(request: HttpRequest) -> HttpResponse:
    return JsonResponse({"status": "ok"})


urlpatterns = [
    path("orders", orders),
    path("health", health),
]
