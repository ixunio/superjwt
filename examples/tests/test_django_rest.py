"""The Django REST example is closed by default."""

import django
import pytest
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory

from conftest import provider_key
from provider import Provider, make_token


django.setup()


@pytest.mark.parametrize("scope", ["", "orders:read"])
def test_view_without_scope(provider: Provider, scope: str) -> None:
    from rest_framework.views import APIView

    class Forgotten(APIView):
        def get(self, request: Request) -> Response:
            return Response({"secret": 1})

    view = Forgotten.as_view()
    assert view(APIRequestFactory().get("/")).status_code == 401
    header = f"Bearer {make_token(provider_key, scope=scope)}"
    with pytest.raises(AttributeError, match="required_scope"):
        view(APIRequestFactory().get("/", HTTP_AUTHORIZATION=header))
