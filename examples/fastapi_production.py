from typing import Annotated, Any

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer

from access_tokens import AccessClaims, AccessError, check_access


app = FastAPI()
show_authorize_button = HTTPBearer(auto_error=False)  # in /docs


@app.exception_handler(AccessError)
async def refuse(request: Request, error: AccessError) -> JSONResponse:
    return JSONResponse({"detail": error.detail}, error.status, error.headers)


def require(scope: str) -> Any:
    # without 'async', FastAPI runs it in a thread: a download of keys blocks nothing
    def get_claims(
        request: Request, _: Annotated[Any, Depends(show_authorize_button)]
    ) -> AccessClaims:
        return check_access(request.headers.get("Authorization"), scope)

    return Depends(get_claims)


@app.get("/orders")
def orders(claims: Annotated[AccessClaims, require("orders:read")]) -> dict[str, str]:
    return {"user": claims.sub}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
