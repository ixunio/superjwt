from django.urls import path
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView


class Orders(APIView):
    required_scope = "orders:read"

    def get(self, request: Request) -> Response:
        return Response({"user": request.user.pk})


class Health(APIView):
    permission_classes = (AllowAny,)

    def get(self, request: Request) -> Response:
        return Response({"status": "ok"})


urlpatterns = [
    path("orders", Orders.as_view()),
    path("health", Health.as_view()),
]
