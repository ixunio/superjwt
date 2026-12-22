"""Whatever a token contains, decode() and inspect() only raise a SuperJWTError."""

import json
import random
import sys
import threading
from typing import Any

import pytest
from superjwt import Alg, OctKey, Validation, decode, encode, inspect
from superjwt.exceptions import (
    AlgorithmMismatchError,
    ClaimsValidationError,
    InvalidHeadersError,
    InvalidPayloadError,
    InvalidTokenError,
    SuperJWTError,
)
from superjwt.jws import jws_decode
from superjwt.utils import urlsafe_b64encode


SECRET_KEY = "test-secret-key-32-bytes-long!!!"
HEADERS = b'{"alg":"HS256","typ":"JWT"}'


def forge(payload: bytes, headers: bytes = HEADERS) -> bytes:
    """Sign a token as another JWT library would do, whatever it contains."""
    signing_input = urlsafe_b64encode(headers) + b"." + urlsafe_b64encode(payload)
    signature = Alg.HS256.get_instance().sign(
        signing_input, OctKey.import_key(SECRET_KEY)
    )
    return signing_input + b"." + urlsafe_b64encode(signature)


@pytest.mark.parametrize("headers_validation", [Validation.DEFAULT, Validation.DISABLE])
@pytest.mark.parametrize(
    "data",
    [
        b'{"alg":"\\ud800"}',
        b'{"alg":"HS256","kid":"\\uDFFF"}',
        b'{"alg":"HS256","x":[{"a":"\\udc00\\ud800"}]}',
        b'{"alg":"HS256","\\ud83d":1}',
    ],
)
def test_lone_surrogate(data: bytes, headers_validation: Any):
    """Python cannot write such a text: not in a response, nor in a log or a database."""
    with pytest.raises(InvalidHeadersError, match="not a valid JSON") as exc:
        decode(
            forge(b"{}", data),
            SECRET_KEY,
            Alg.HS256,
            headers_validation=headers_validation,
        )
    str(exc.value).encode("utf-8")
    with pytest.raises(InvalidPayloadError, match="not a valid JSON"):
        decode(forge(data), SECRET_KEY, Alg.HS256, validation=headers_validation)


def test_surrogate_pairs_and_escaped_escapes_are_read():
    data = b'{"a":"\\ud83d\\ude00","b":"\\\\ud800","\\uD83D\\uDE00":"\\u00e9"}'
    expected = {"a": "\U0001f600", "b": "\\ud800", "\U0001f600": "é"}
    assert decode(forge(data), SECRET_KEY, Alg.HS256).to_dict() == expected


@pytest.mark.parametrize("headers_validation", [Validation.DISABLE, None])
@pytest.mark.parametrize(
    "headers",
    [
        b"{}",
        b'{"typ":"JWT"}',
        b'{"alg":null}',
        b'{"alg":256}',
        b'{"alg":["HS256"]}',
        b'{"alg":{"HS256":1}}',
        b'{"alg":"HS256 "}',
        b'{"alg":"hs256"}',
        b'{"cls":1}',
        b'{"_fields_set":1}',
    ],
)
def test_unusable_algorithm_without_headers_validation(
    headers: bytes, headers_validation: Any
):
    with pytest.raises(AlgorithmMismatchError):
        decode(
            forge(b"{}", headers),
            SECRET_KEY,
            Alg.HS256,
            headers_validation=headers_validation,
        )


@pytest.mark.parametrize("text", ["é", "\ud800", "𒃲", "\u202e"])
@pytest.mark.parametrize("segment", [0, 1, 2])
def test_text_token_with_a_character_which_is_not_ascii(text: str, segment: int):
    parts = encode({"sub": "user123"}, SECRET_KEY, Alg.HS256).decode().split(".")
    parts[segment] += text
    compact = ".".join(parts)
    for read in (
        lambda: decode(compact, SECRET_KEY, Alg.HS256),
        lambda: inspect(compact),
    ):
        with pytest.raises(InvalidTokenError, match="ASCII") as exc:
            read()
        # the token is not kept in the chain of errors
        assert exc.value.__cause__ is None
        assert exc.value.__suppress_context__


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-32", "utf-8-sig"])
def test_json_in_another_encoding_than_utf8(encoding: str):
    data = json.dumps({"alg": "HS256", "sub": "user123"}).encode(encoding)
    with pytest.raises(InvalidPayloadError, match="not a valid JSON"):
        decode(forge(data), SECRET_KEY, Alg.HS256)
    with pytest.raises(InvalidHeadersError, match="not a valid JSON"):
        decode(forge(b"{}", data), SECRET_KEY, Alg.HS256)
    with pytest.raises(InvalidPayloadError, match="not a valid JSON"):
        inspect(forge(data))


@pytest.mark.parametrize(
    "data",
    [
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":[-Infinity]}',
        b'{"exp":NaN}',
        b'{"a":"\xff"}',
        b'{"a":1}{"b":2}',
        b'{"a":' + b"1" * 5000 + b"}",
        b"",
        b" ",
    ],
)
def test_invalid_json(data: bytes):
    if data:
        with pytest.raises(InvalidPayloadError, match="not a valid JSON"):
            decode(forge(data), SECRET_KEY, Alg.HS256)
    with pytest.raises(InvalidHeadersError, match="not a valid JSON"):
        decode(forge(b"{}", data), SECRET_KEY, Alg.HS256)


@pytest.mark.parametrize("data", [b"[]", b"null", b'"text"', b"1"])
def test_json_which_is_not_an_object(data: bytes):
    with pytest.raises(InvalidPayloadError, match="does not result in a mapping"):
        decode(forge(data), SECRET_KEY, Alg.HS256)
    with pytest.raises(InvalidHeadersError, match="does not result in a mapping"):
        decode(forge(b"{}", data), SECRET_KEY, Alg.HS256)


def test_very_nested_json():
    """The recursion limit of Python is reached much sooner in some threads."""
    depth = 5_000
    nested = b'{"a":' + b"[" * depth + b"]" * depth + b"}"
    outcomes = []

    def read() -> None:
        for use in (
            lambda: decode(forge(nested), SECRET_KEY, Alg.HS256),
            lambda: decode(forge(b"{}", nested), SECRET_KEY, Alg.HS256),
            lambda: inspect(forge(nested)),
        ):
            try:
                use()
                outcomes.append(None)
            except Exception as e:
                outcomes.append(e)

    previous = threading.stack_size(1024 * 1024)
    limit = sys.getrecursionlimit()
    try:
        sys.setrecursionlimit(300)
        thread = threading.Thread(target=read)
        thread.start()
        thread.join()
    finally:
        sys.setrecursionlimit(limit)
        threading.stack_size(previous)
    assert len(outcomes) == 3
    assert [
        e for e in outcomes if e is not None and not isinstance(e, SuperJWTError)
    ] == []
    assert isinstance(outcomes[1], InvalidHeadersError)


def test_json_beyond_the_recursion_limit(monkeypatch: pytest.MonkeyPatch):
    """The same on every version of Python, whatever its own limit is."""

    class Decoder:
        def decode(self, text: str) -> None:
            raise RecursionError("maximum recursion depth exceeded")

    compact = forge(b"{}")
    monkeypatch.setattr("superjwt.utils._json_decoder", Decoder())
    with pytest.raises(InvalidPayloadError, match="not a valid JSON"):
        inspect(compact)
    monkeypatch.setattr("superjwt.utils._json_unique_names_decoder", Decoder())
    with pytest.raises(InvalidHeadersError, match="not a valid JSON"):
        inspect(compact)


def test_random_tokens():
    """Changed bytes in the headers and in the payload, with a valid signature."""
    rng = random.Random(8725)
    pieces = [
        b'"', b"\\", b"\\ud800", b"\\u0000", b"{", b"}", b"[", b"]", b":", b",", b"null",
        b"true", b"-1", b"1e999", b"-0.0", b"1e-7", b"99999999999999999999", b"NaN",
        b'"exp"', b'"nbf"', b'"iat"', b'"aud"', b'"crit"', b'"alg"', b'"kid"', b'"cls"',
        b"\xff", b"\xed\xa0\x80", b" ", b"\n",
    ]  # fmt: skip
    templates = (
        b'{"alg":"HS256","typ":"JWT","kid":"a","x":["kid"]}',
        b'{"sub":"a","aud":["b"],"exp":2000000000,"nbf":1.5,"iat":1,"x":{"y":[]}}',
    )

    def change(data: bytes) -> bytes:
        for _ in range(rng.randint(1, 3)):
            start = rng.randrange(len(data) + 1)
            end = min(len(data), start + rng.randrange(6))
            data = data[:start] + rng.choice(pieces) + data[end:]
        return data

    accepted = 0
    for _ in range(4_000):
        headers, payload = (rng.choice((t, change(t))) for t in templates)
        compact = forge(payload, headers if rng.random() < 0.5 else HEADERS)
        for validation in (Validation.DEFAULT, Validation.DISABLE):
            try:
                decode(
                    compact,
                    SECRET_KEY,
                    Alg.HS256,
                    validation=validation,
                    headers_validation=validation,
                )
                accepted += 1
            except SuperJWTError as e:
                str(e).encode("utf-8", "surrogatepass")
        try:
            inspect(compact)
        except SuperJWTError:
            pass
    assert accepted > 100


def test_wrong_type_is_a_mistake_of_the_caller():
    for compact in (None, 1, ["a.b.c"]):
        with pytest.raises(TypeError):
            decode(compact, SECRET_KEY, Alg.HS256)  # type: ignore[arg-type]


def test_nothing_is_refused_from_an_ordinary_token():
    claims = {"name": "Zoé 𒃲", "n": 1.5e-7, "big": 10**40, "x": [None, True, {"a": -0.0}]}
    data = json.dumps(claims, ensure_ascii=False).encode()
    assert jws_decode(forge(data), SECRET_KEY, Alg.HS256.get_instance()) == claims
    assert decode(forge(data), SECRET_KEY, Alg.HS256).to_dict() == claims
    with pytest.raises(ClaimsValidationError):
        decode(forge(b'{"sub":1}'), SECRET_KEY, Alg.HS256)
