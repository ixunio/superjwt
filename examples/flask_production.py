from collections.abc import Callable
from functools import wraps
from typing import Any

from flask import Flask, request
from flask.typing import ResponseReturnValue

from access_tokens import AccessClaims, AccessError, check_access


View = Callable[..., ResponseReturnValue]

app = Flask(__name__)


@app.errorhandler(AccessError)
def refuse(error: AccessError) -> ResponseReturnValue:
    return {"detail": error.detail}, error.status, error.headers


def require(scope: str) -> Callable[[View], View]:
    """Only call a view with a token that has this scope, and give it the claims."""

    def decorator(view: View) -> View:
        @wraps(view)
        def checked_view(*args: Any, **kwargs: Any) -> ResponseReturnValue:
            claims = check_access(request.headers.get("Authorization"), scope)
            return view(claims, *args, **kwargs)

        return checked_view

    return decorator


@app.get("/orders")
@require("orders:read")
def orders(claims: AccessClaims) -> ResponseReturnValue:
    return {"user": claims.sub}


@app.get("/health")
def health() -> ResponseReturnValue:
    return {"status": "ok"}
