"""The keys that someone else publishes at an address, downloaded when they are needed."""

import logging
import math
import threading
import time
from collections.abc import Iterable
from http.client import HTTPException
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from superjwt.algorithms import Alg
from superjwt.exceptions import InvalidKeyError, KeysUnavailableError, UnknownKeyError
from superjwt.keys import Key
from superjwt.keyset import KeySet, read_allowed_algorithms
from superjwt.utils import trim_str


# in seconds, between two downloads. PAUSE is shorter if the keys are renewed more often
PAUSE = 60
PAUSE_WITHOUT_KEYS = 5

# far above what is seen in practice
MAX_DOCUMENT_BYTES = 1_000_000

logger = logging.getLogger(__name__)


class _RefuseRedirect(HTTPRedirectHandler):
    """Only trust the address that the application gives. The answer is then an HTTPError."""

    def redirect_request(
        self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


class RemoteKeySet:
    """The published keys of an identity provider, to use with decode_with_key_set().

    The keys are downloaded for the first token, then renewed. Make one for each publisher
    and keep it as long as the application runs. All the threads can use it. In async code,
    call decode_with_key_set() in a thread, because it sometimes waits for a download.
    """

    def __init__(
        self,
        url: str,
        algorithms: Iterable[Alg | str],
        *,
        renew_after: float = 600,
        keep_for: float = 86_400,
        timeout: float = 5,
        allow_http: bool = False,
    ):
        """Nothing is downloaded yet: call load() to do it now.

        Args:
            url: The address of the document with the keys, which is the 'jwks_uri' of an
                identity provider. It comes from your settings, never from a token.
            algorithms: The algorithms that this publisher is expected to use, for instance
                [Alg.RS256].
            renew_after: Seconds after which the keys are downloaded again. A key that the
                publisher removes can be accepted until then.
            keep_for: Seconds during which the keys are used if the publisher does not answer
                any more.
            timeout: Seconds to wait for the publisher each time that it is silent, and for
                the whole document.
            allow_http: Accept an address without TLS. Anyone on the network between you and
                the publisher can then replace the keys, and sign any token.
        """
        if not isinstance(url, str):
            raise TypeError("Address of the keys must be a str")
        if not url.isascii() or not url.isprintable() or " " in url:
            raise ValueError("Address of the keys must be in ASCII and without spaces")
        address = urlsplit(url)
        if not address.hostname or address.scheme not in ("https", "http"):
            raise ValueError("Address of the keys must start with 'https://'")
        if address.scheme == "http" and not allow_http:
            raise ValueError(
                "Address of the keys must start with 'https://', otherwise anyone on the "
                "network can replace the keys. If this network is safe, use allow_http=True"
            )
        if "@" in address.netloc:
            # they are not sent, and would be in the logs
            raise ValueError("Address of the keys must not have a user or a password")
        _ = address.port  # raises a ValueError if it is not correct
        if not 0 < renew_after <= keep_for or not 0 < timeout < math.inf:
            raise ValueError(
                "'renew_after' and 'timeout' must be positive, and 'keep_for' must not be "
                "shorter than 'renew_after'"
            )
        self.url = url
        self._algorithms = read_allowed_algorithms(algorithms)
        self._renew_after = renew_after
        self._keep_for = keep_for
        self._pause = min(PAUSE, renew_after)
        self._timeout = timeout

        self._lock = threading.Lock()
        self._keys: KeySet | None = None
        self._failure = ""
        self._next_download = self._renew_at = self._drop_at = time.monotonic()

    def load(self) -> KeySet:
        """Get the current keys. They are downloaded if there are none, or if they are old.

        Raises:
            KeysUnavailableError: There is no key to use, and the download has failed.
        """
        return self._get()

    def find(self, kid: str | None) -> tuple[Key, str]:
        """Get the key that a token names, and the only algorithm that it can be used with.

        The keys are downloaded again if this one is unknown, because the publisher can have
        a new key, but not too often: anyone can write any name in a token.
        """
        try:
            return self._get().find(kid)
        except UnknownKeyError:
            if kid is None:
                raise
        return self._get(renew=True).find(kid)

    def _get(self, *, renew: bool = False) -> KeySet:
        now = time.monotonic()
        # one thread downloads. The others wait for it only if their keys cannot be used
        must_wait = renew or now >= self._drop_at
        if (must_wait or now >= self._renew_at) and self._lock.acquire(
            blocking=must_wait
        ):
            try:
                if time.monotonic() >= self._next_download:
                    self._download()
            finally:
                self._lock.release()

        if self._keys is None or now >= self._drop_at:
            raise KeysUnavailableError(
                f"Published keys cannot be downloaded: {self._failure}"
            )
        return self._keys

    def _download(self) -> None:
        # some publishers refuse the name that Python gives by default
        request = Request(self.url, headers={"User-Agent": "superjwt"})
        try:
            keys = KeySet.from_jwks(self._read(request), self._algorithms)
        except (OSError, HTTPException, InvalidKeyError) as e:
            if isinstance(e, HTTPError):
                e.close()
            self._failure = trim_str(str(e) or type(e).__name__)
            now = time.monotonic()
            if now < self._drop_at:
                # without waiting any more when the keys cannot be used
                self._next_download = min(now + self._pause, self._drop_at)
            else:
                self._next_download = now + PAUSE_WITHOUT_KEYS
            logger.warning("Published keys cannot be downloaded: %s", self._failure)
        else:
            now = time.monotonic()
            self._keys = keys
            self._next_download = now + self._pause
            self._renew_at = now + self._renew_after
            self._drop_at = now + self._keep_for

    def _read(self, request: Request) -> bytes:
        end = time.monotonic() + self._timeout
        document = b""
        with build_opener(_RefuseRedirect).open(
            request, timeout=self._timeout
        ) as response:
            # read1() returns what has arrived. read() would wait for a publisher that sends
            # one byte from time to time
            while part := response.read1(MAX_DOCUMENT_BYTES):
                document += part
                if len(document) > MAX_DOCUMENT_BYTES:
                    raise InvalidKeyError("Key set is too long")
                if time.monotonic() > end:
                    raise TimeoutError("timed out")
        return document

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.url!r})"
