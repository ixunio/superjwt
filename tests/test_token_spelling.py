"""A token cannot be written in another way, which a list of revoked tokens would miss.

This is about the encoding. With ECDSA (ES256...) anyone can make a second valid signature
from the first one, so an application revokes tokens by their 'jti' claim, not by text.
"""

import string

import pytest
from superjwt import Alg, decode, encode, inspect
from superjwt.exceptions import InvalidTokenError
from superjwt.utils import urlsafe_b64decode, urlsafe_b64encode


SECRET_KEY = "test-secret-key-32-bytes-long!!!"


@pytest.mark.parametrize("segment", [0, 1, 2])
@pytest.mark.parametrize("padding", ["=", "==", "===", "====", "\n", " ", "%3D"])
def test_nothing_can_be_added_to_a_segment(segment: int, padding: str):
    for size in range(4):  # segments of every length modulo 4
        compact = encode({"a": "x" * size}, SECRET_KEY, Alg.HS256).decode()
        parts = compact.split(".")
        parts[segment] += padding
        for read in (
            lambda text: decode(text, SECRET_KEY, Alg.HS256),
            lambda text: inspect(text),
        ):
            with pytest.raises(InvalidTokenError):
                read(".".join(parts))
            assert read(compact)


def test_no_other_character_gives_the_same_signature():
    """The last character has bits that are not used: they must be zero."""
    for alg in (Alg.HS256, Alg.HS384, Alg.HS512):
        key = "a" * 64
        compact = encode({"sub": "user123"}, key, alg).decode()
        accepted = []
        for last in string.printable:
            try:
                decode(compact[:-1] + last, key, alg)
                accepted.append(last)
            except InvalidTokenError:
                pass
        assert accepted == [compact[-1]]


def test_decoding_accepts_exactly_what_encoding_writes():
    for size in range(1, 5):
        for value in range(256):
            data = bytes([value]) * size
            encoded = urlsafe_b64encode(data)
            assert urlsafe_b64decode(encoded) == data
            for other in (
                encoded + b"=",
                encoded + b"==",
                encoded + b"\n",
                b"=" + encoded,
            ):
                with pytest.raises(ValueError):
                    urlsafe_b64decode(other)
