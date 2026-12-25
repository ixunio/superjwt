"""Run the examples with the servers of their frameworks, to test them over HTTP."""

import asyncio
import json
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection
from importlib import import_module
from socketserver import ThreadingMixIn
from typing import Any, NamedTuple
from urllib.parse import urlencode
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

import django
import uvicorn
from aiohttp import web
from django.core.handlers.wsgi import WSGIHandler


class Response(NamedTuple):
    status: int
    headers: dict[str, str]  # with names in lower case
    text: str

    def json(self) -> Any:
        return json.loads(self.text)


class Client:
    def __init__(self, port: int):
        self.port = port

    def send(
        self, method: str, path: str, body: str | None = None, **headers: str
    ) -> Response:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            names = {name.replace("_", "-"): value for name, value in headers.items()}
            connection.request(method, path, body, names)
            response = connection.getresponse()
            found = {name.lower(): value for name, value in response.getheaders()}
            return Response(response.status, found, response.read().decode())
        finally:
            connection.close()

    def get(self, path: str, token: str | None = None) -> Response:
        headers = {} if token is None else {"Authorization": f"Bearer {token}"}
        return self.send("GET", path, **headers)

    def login(self, username: str, password: str) -> Response:
        form = urlencode({"username": username, "password": password})
        content_type = "application/x-www-form-urlencoded"
        return self.send("POST", "/login", form, Content_Type=content_type)


@contextmanager
def serve_asgi(app: Any) -> Iterator[int]:
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="on"))
    listener = socket.create_server(("127.0.0.1", 0))
    thread = threading.Thread(target=server.run, args=([listener],), daemon=True)
    thread.start()
    while not server.started and thread.is_alive():
        time.sleep(0.01)
    try:
        yield listener.getsockname()[1]
    finally:
        server.should_exit = True
        thread.join(10)
        listener.close()


class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class SilentHandler(WSGIRequestHandler):
    def log_message(self, *args: Any) -> None:
        pass


@contextmanager
def serve_wsgi(app: Any) -> Iterator[int]:
    with make_server(
        "127.0.0.1", 0, app, ThreadingWSGIServer, SilentHandler
    ) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server.server_port
        finally:
            server.shutdown()


@contextmanager
def serve_aiohttp(app: web.Application) -> Iterator[int]:
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()

    async def start() -> web.AppRunner:
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        return runner

    runner = asyncio.run_coroutine_threadsafe(start(), loop).result(10)
    try:
        yield runner.addresses[0][1]
    finally:
        asyncio.run_coroutine_threadsafe(runner.cleanup(), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)
        loop.close()


def make_django_app(urls: str) -> WSGIHandler:
    """Django has one list of URLs per process: replace it to serve several examples."""
    django.setup()

    class Handler(WSGIHandler):
        def get_response(self, request: Any) -> Any:
            request.urlconf = urls
            return super().get_response(request)

    return Handler()


@contextmanager
def serve(example: str) -> Iterator[Client]:
    if example.startswith("django"):
        server = serve_wsgi(make_django_app(example))
    else:
        app = import_module(example).app
        if example.startswith(("flask", "werkzeug")):
            server = serve_wsgi(app)
        elif example.startswith("aiohttp"):
            server = serve_aiohttp(app)
        else:
            server = serve_asgi(app)
    with server as port:
        yield Client(port)
