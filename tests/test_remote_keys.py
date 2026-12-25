"""The published keys are downloaded when they are needed, and not more often."""

import json
import logging
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any

import pytest

from superjwt import (
    Alg,
    ECKey,
    Key,
    KeySet,
    RemoteKeySet,
    decode_with_key_set,
    encode,
    remote_keys,
)
from superjwt.exceptions import (
    InvalidAlgorithmError,
    InvalidTokenError,
    KeysUnavailableError,
    SignatureVerificationError,
    UnknownKeyError,
)


def make_key(kid: str) -> ECKey:
    key = ECKey.generate("P-384")
    key.kid = kid
    return key


KEY = make_key("first")
NEW_KEY = make_key("new")
TOKEN = encode({"sub": "me"}, KEY, Alg.ES384)
NEW_TOKEN = encode({"sub": "me"}, NEW_KEY, Alg.ES384)
JWKS = json.dumps(KeySet([KEY]).to_jwks()).encode()

RENEW_AFTER = 600
KEEP_FOR = 86_400


class Publisher:
    """A server on this computer, which counts the downloads."""

    def __init__(self) -> None:
        self.document = JWKS
        self.status = 200
        self.location: str | None = None
        self.delay = 0.0
        self.delay_of_each_byte = 0.0
        self.requests: list[Any] = []
        publisher = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                publisher.requests.append((self.path, self.headers["User-Agent"]))
                time.sleep(publisher.delay)
                self.send_response(publisher.status)
                if publisher.location is not None:
                    self.send_header("Location", publisher.location)
                self.end_headers()
                if publisher.delay_of_each_byte:
                    with suppress(OSError):  # the client can leave before the end
                        for byte in publisher.document:
                            self.wfile.write(bytes([byte]))
                            time.sleep(publisher.delay_of_each_byte)
                else:
                    self.wfile.write(publisher.document)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/keys"
        # a short interval, to stop at once at the end of a test
        run = threading.Thread(target=self.server.serve_forever, args=(0.01,))
        run.start()

    def publish(self, *keys: Key) -> None:
        self.document = json.dumps(KeySet(keys).to_jwks()).encode()

    @property
    def downloads(self) -> int:
        return len(self.requests)


@pytest.fixture
def publisher() -> Iterator[Publisher]:
    publisher = Publisher()
    yield publisher
    publisher.server.shutdown()
    publisher.server.server_close()


class Clock:
    now = 5000.0

    def monotonic(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(remote_keys, "time", SimpleNamespace(monotonic=clock.monotonic))
    return clock


def remote(publisher: Publisher, **options: Any) -> RemoteKeySet:
    return RemoteKeySet(publisher.url, [Alg.ES384], allow_http=True, **options)


def get_result(token: bytes, keys: RemoteKeySet) -> str:
    try:
        return str(decode_with_key_set(token, keys).sub)
    except (InvalidTokenError, KeysUnavailableError) as error:
        return type(error).__name__


class TestSettings:
    @pytest.mark.parametrize(
        "url",
        [
            "",
            "example.com/keys",
            "//example.com/keys",
            "https://",
            "https:///keys",
            "file:///etc/keys.json",
            "ftp://example.com/keys",
            "data:application/json,{}",
        ],
    )
    @pytest.mark.parametrize("allow_http", [True, False])
    def test_not_an_address(self, url: str, allow_http: bool):
        with pytest.raises(ValueError, match="must start with 'https://'"):
            RemoteKeySet(url, [Alg.RS256], allow_http=allow_http)

    @pytest.mark.parametrize(
        ("url", "error"),
        [
            ("https://example.com/clés", "in ASCII and without spaces"),
            ("https://example.com/my keys", "in ASCII and without spaces"),
            ("https://example.com/keys\n", "in ASCII and without spaces"),
            (" https://example.com/keys", "in ASCII and without spaces"),
            ("https://example.com:abc/keys", "Port"),
            ("https://example.com:99999/keys", "Port"),
            ("https://[::1/keys", "IPv6"),
            ("https://me:secret@example.com/keys", "a user or a password"),
            ("https://me@example.com/keys", "a user or a password"),
        ],
    )
    def test_incorrect_address(self, url: str, error: str):
        """A mistake is found at once, not at the first token."""
        with pytest.raises(ValueError, match=error) as caught:
            RemoteKeySet(url, [Alg.RS256])
        assert "secret" not in str(caught.value)

    def test_not_a_text(self):
        with pytest.raises(TypeError, match="must be a str"):
            RemoteKeySet(b"https://example.com/keys", [Alg.RS256])  # type: ignore[arg-type]

    def test_http_must_be_allowed(self):
        with pytest.raises(ValueError, match="allow_http=True"):
            RemoteKeySet("http://example.com/keys", [Alg.RS256])
        RemoteKeySet("http://example.com/keys", [Alg.RS256], allow_http=True)
        RemoteKeySet("HTTPS://example.com/keys", [Alg.RS256])

    @pytest.mark.parametrize("algorithms", [[], ["HS256"], ["RS256", "HS256"], ["none"]])
    def test_algorithms(self, algorithms: list[str]):
        """A mistake is found at once, not at the first token."""
        with pytest.raises(InvalidAlgorithmError):
            RemoteKeySet("https://example.com/keys", algorithms)
        with pytest.raises(TypeError, match="must be a list"):
            RemoteKeySet("https://example.com/keys", Alg.RS256)

    @pytest.mark.parametrize(
        "options",
        [
            {"renew_after": 0},
            {"renew_after": -1},
            {"timeout": 0},
            {"timeout": float("inf")},
            {"timeout": float("nan")},
            {"renew_after": 600, "keep_for": 599},
            {"renew_after": float("nan")},
        ],
    )
    def test_durations(self, options: dict[str, float]):
        with pytest.raises(ValueError, match="must be positive"):
            RemoteKeySet("https://example.com/keys", [Alg.RS256], **options)

    def test_text(self):
        keys = RemoteKeySet("https://example.com/keys", [Alg.RS256])
        assert repr(keys) == "RemoteKeySet('https://example.com/keys')"


class TestDownload:
    def test_when_needed(self, publisher: Publisher):
        keys = remote(publisher)
        assert publisher.downloads == 0
        for _ in range(3):
            assert decode_with_key_set(TOKEN, keys).sub == "me"
        assert publisher.requests == [("/keys", "superjwt")]

    def test_load(self, publisher: Publisher):
        """To download at the start, or to see the keys that are left out."""
        rsa = {"kty": "RSA", "n": "AQAB", "e": "AQAB", "kid": "weak"}
        document = KeySet([KEY]).to_jwks()
        document["keys"].append(rsa)
        publisher.document = json.dumps(document).encode()
        keys = remote(publisher)
        assert [key.kid for key in keys.load()] == ["first"]
        assert [skipped.kid for skipped in keys.load().skipped] == ["weak"]
        assert publisher.downloads == 1

    def test_once_for_all_the_threads(self, publisher: Publisher):
        publisher.delay = 0.2
        keys = remote(publisher)
        with ThreadPoolExecutor(20) as pool:
            assert set(pool.map(get_result, [TOKEN] * 40, [keys] * 40)) == {"me"}
        assert publisher.downloads == 1

    def test_not_for_a_malformed_token(self, publisher: Publisher):
        with pytest.raises(InvalidTokenError):
            decode_with_key_set(b"abc", remote(publisher))
        assert publisher.downloads == 0

    def test_only_the_expected_algorithms(self, publisher: Publisher):
        keys = RemoteKeySet(publisher.url, [Alg.RS256], allow_http=True)
        with pytest.raises(KeysUnavailableError, match="not for one of the allowed"):
            decode_with_key_set(TOKEN, keys)


class TestRenewal:
    def test_new_key(self, publisher: Publisher, clock: Clock):
        keys = remote(publisher)
        assert get_result(TOKEN, keys) == "me"
        publisher.publish(KEY, NEW_KEY)

        clock.now += remote_keys.PAUSE - 1  # too early
        assert get_result(NEW_TOKEN, keys) == "UnknownKeyError"
        assert publisher.downloads == 1
        clock.now += 1
        assert get_result(NEW_TOKEN, keys) == "me"
        assert get_result(TOKEN, keys) == "me"
        assert publisher.downloads == 2

    def test_unknown_names_are_not_a_flood(self, publisher: Publisher, clock: Clock):
        keys = remote(publisher)
        assert get_result(NEW_TOKEN, keys) == "UnknownKeyError"
        assert publisher.downloads == 1
        clock.now += remote_keys.PAUSE
        with ThreadPoolExecutor(20) as pool:
            results = pool.map(get_result, [NEW_TOKEN] * 40, [keys] * 40)
            assert set(results) == {"UnknownKeyError"}
        assert publisher.downloads == 2

    def test_token_without_a_name(self, publisher: Publisher, clock: Clock):
        """A new key would not help."""
        nameless = ECKey.import_key(KEY.private_key)
        token = encode({"sub": "me"}, nameless, Alg.ES384)
        keys = remote(publisher)
        assert get_result(token, keys) == "me"
        publisher.publish(KEY, NEW_KEY)
        clock.now += RENEW_AFTER
        with pytest.raises(UnknownKeyError, match="does not name its key"):
            decode_with_key_set(token, keys)
        clock.now += remote_keys.PAUSE
        assert get_result(token, keys) == "UnknownKeyError"
        assert publisher.downloads == 2

    def test_removed_key(self, publisher: Publisher, clock: Clock):
        keys = remote(publisher)
        assert get_result(TOKEN, keys) == "me"
        publisher.publish(NEW_KEY)
        clock.now += RENEW_AFTER - 1
        assert get_result(TOKEN, keys) == "me"
        clock.now += 1
        assert get_result(TOKEN, keys) == "UnknownKeyError"

    def test_replaced_key(self, publisher: Publisher, clock: Clock):
        keys = remote(publisher)
        assert get_result(TOKEN, keys) == "me"
        publisher.publish(make_key("first"))
        clock.now += RENEW_AFTER
        with pytest.raises(SignatureVerificationError):
            decode_with_key_set(TOKEN, keys)

    def test_the_others_do_not_wait(self, publisher: Publisher, clock: Clock):
        keys = remote(publisher)
        assert get_result(TOKEN, keys) == "me"
        clock.now += RENEW_AFTER
        publisher.delay = 1.0
        with ThreadPoolExecutor(1) as pool:
            renewal = pool.submit(get_result, TOKEN, keys)
            while publisher.downloads == 1:
                time.sleep(0.01)
            start = time.perf_counter()
            assert get_result(TOKEN, keys) == "me"
            assert time.perf_counter() - start < 0.5
            assert renewal.result() == "me"
        assert publisher.downloads == 2

    def test_too_old_keys_are_not_used_in_the_meantime(
        self, publisher: Publisher, clock: Clock
    ):
        """An application without requests for a long time does not trust its keys."""
        keys = remote(publisher)
        assert get_result(TOKEN, keys) == "me"
        publisher.publish(NEW_KEY)
        publisher.delay = 0.2
        clock.now += KEEP_FOR
        with ThreadPoolExecutor(5) as pool:
            results = pool.map(get_result, [TOKEN] * 5, [keys] * 5)
            assert set(results) == {"UnknownKeyError"}
        assert publisher.downloads == 2

    def test_durations(self, publisher: Publisher, clock: Clock):
        keys = remote(publisher, renew_after=100, keep_for=200)
        assert get_result(TOKEN, keys) == "me"
        publisher.status = 500
        clock.now += 199
        assert get_result(TOKEN, keys) == "me"
        assert publisher.downloads == 2
        clock.now += 1
        assert get_result(TOKEN, keys) == "KeysUnavailableError"

    def test_short_durations(self, publisher: Publisher, clock: Clock):
        """The pause between two downloads does not prevent a normal renewal."""
        keys = remote(publisher, renew_after=10, keep_for=20)
        for _ in range(100):
            assert get_result(TOKEN, keys) == "me"
            clock.now += 1
        assert publisher.downloads == 10


class TestFailure:
    @pytest.mark.parametrize(
        "document",
        [
            b"",
            b"<html>",
            b"{}",
            b'{"keys": []}',
            b"[" * 99_999,
            b"\xff\xfe",
            JWKS + b" " * remote_keys.MAX_DOCUMENT_BYTES,
        ],
        ids=["empty", "html", "no keys", "no key", "nested", "not UTF-8", "too long"],
    )
    def test_wrong_document(self, publisher: Publisher, clock: Clock, document: bytes):
        publisher.document = document
        keys = remote(publisher)
        with pytest.raises(KeysUnavailableError, match=r"Key set|No published key"):
            decode_with_key_set(TOKEN, keys)

        # a pause, then a new attempt
        clock.now += remote_keys.PAUSE_WITHOUT_KEYS - 1
        assert get_result(TOKEN, keys) == "KeysUnavailableError"
        assert publisher.downloads == 1
        publisher.document = JWKS
        clock.now += 1
        assert get_result(TOKEN, keys) == "me"

    @pytest.mark.parametrize("status", [404, 429, 500, 503])
    def test_wrong_status(self, publisher: Publisher, status: int):
        publisher.status = status
        with pytest.raises(KeysUnavailableError, match=f"HTTP Error {status}"):
            remote(publisher).load()

    @pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
    def test_redirect_is_refused(self, publisher: Publisher, status: int):
        publisher.status = status
        publisher.location = publisher.url + "/other"
        with pytest.raises(KeysUnavailableError, match=f"HTTP Error {status}"):
            remote(publisher).load()
        assert publisher.downloads == 1

    def test_no_answer(self):
        # nothing listens to this port
        keys = RemoteKeySet("http://127.0.0.1:1/keys", [Alg.ES384], allow_http=True)
        with pytest.raises(KeysUnavailableError, match="refused"):
            keys.load()

    def test_slow_answer(self, publisher: Publisher):
        publisher.delay = 1.0
        start = time.perf_counter()
        with pytest.raises(KeysUnavailableError, match="timed out"):
            remote(publisher, timeout=0.05).load()
        assert time.perf_counter() - start < 0.5

    def test_endless_answer(self, publisher: Publisher):
        """The publisher is never silent for a long time, but does not finish."""
        publisher.delay_of_each_byte = 0.02
        start = time.perf_counter()
        with pytest.raises(KeysUnavailableError, match="timed out"):
            remote(publisher, timeout=0.2).load()
        assert time.perf_counter() - start < 1

    def test_answer_in_several_parts(self, publisher: Publisher):
        publisher.delay_of_each_byte = 0.0001
        assert [key.kid for key in remote(publisher).load()] == ["first"]

    def test_answer_that_is_not_http(self, monkeypatch: pytest.MonkeyPatch):
        """An error can have no text."""

        class Opener:
            def open(self, *args: Any, **kwargs: Any) -> None:
                raise HTTPException

        monkeypatch.setattr(remote_keys, "build_opener", lambda handler: Opener())
        keys = RemoteKeySet("https://example.com/keys", [Alg.ES384])
        with pytest.raises(KeysUnavailableError, match="downloaded: HTTPException"):
            keys.load()

    def test_keys_are_kept(self, publisher: Publisher, clock: Clock):
        keys = remote(publisher)
        assert get_result(TOKEN, keys) == "me"
        publisher.status = 503
        clock.now += RENEW_AFTER
        for _ in range(3):
            assert get_result(TOKEN, keys) == "me"
        assert get_result(NEW_TOKEN, keys) == "UnknownKeyError"
        clock.now += remote_keys.PAUSE - 1
        assert get_result(TOKEN, keys) == "me"
        assert publisher.downloads == 2  # with a pause between two attempts
        clock.now += 1
        assert get_result(TOKEN, keys) == "me"
        assert publisher.downloads == 3

        clock.now += KEEP_FOR
        assert get_result(TOKEN, keys) == "KeysUnavailableError"
        publisher.status = 200
        clock.now += remote_keys.PAUSE_WITHOUT_KEYS
        assert get_result(TOKEN, keys) == "me"

    def test_no_pause_when_the_keys_are_too_old(self, publisher: Publisher, clock: Clock):
        """A failure just before this moment does not delay the next attempt."""
        keys = remote(publisher)
        assert get_result(TOKEN, keys) == "me"
        publisher.status = 503
        clock.now += KEEP_FOR - 1
        assert get_result(TOKEN, keys) == "me"
        publisher.status = 200
        clock.now += 1
        assert get_result(TOKEN, keys) == "me"
        assert publisher.downloads == 3

    def test_keys_that_become_too_old_during_a_download(
        self, publisher: Publisher, clock: Clock
    ):
        """They were correct when the token arrived."""
        keys = remote(publisher)
        assert get_result(TOKEN, keys) == "me"
        publisher.status = 503
        publisher.delay = 0.2
        clock.now += KEEP_FOR - 1
        with ThreadPoolExecutor(1) as pool:
            result = pool.submit(get_result, TOKEN, keys)
            while publisher.downloads == 1:
                time.sleep(0.01)
            clock.now += 1
            assert result.result() == "me"
        assert get_result(TOKEN, keys) == "KeysUnavailableError"

    def test_log(self, publisher: Publisher, caplog: pytest.LogCaptureFixture):
        """The only sign of a failure while the keys are kept."""
        keys = remote(publisher)
        keys.load()
        assert caplog.records == []
        publisher.status = 503
        keys._renew_at = keys._next_download = 0
        keys.load()
        assert [(r.name, r.levelno) for r in caplog.records] == [
            ("superjwt.remote_keys", logging.WARNING)
        ]
        assert "HTTP Error 503" in caplog.text
