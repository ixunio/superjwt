"""The names of the algorithms, and what they give."""

import json

import pytest

from superjwt import Alg, encode
from superjwt.algorithms import ALGORITHM_NAMES, ALGORITHMS
from superjwt.exceptions import AlgorithmNotSupportedError, InvalidAlgorithmError
from superjwt.utils import urlsafe_b64decode

from .tokens import SECRET_KEY


NAMES = (
    "HS256 HS384 HS512 RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES256K ES384 ES512 "
    "Ed25519 Ed448 ML-DSA-44 ML-DSA-65 ML-DSA-87"
).split()


def test_names():
    assert {alg.value for alg in Alg} == ALGORITHM_NAMES == {*NAMES, "EdDSA"}
    assert all(alg == alg.value for alg in Alg)
    # a name of Python cannot have a "-"
    assert all(alg.name == alg.value.replace("-", "_") for alg in Alg)
    assert list(ALGORITHMS) == NAMES


@pytest.mark.parametrize("name", NAMES)
def test_algorithm(name: str):
    algorithm = Alg.get_algorithm(name)
    assert type(algorithm).__name__ == f"{name.replace('-', '')}Algorithm"
    assert algorithm.name == name
    assert algorithm.description
    assert Alg.get_algorithm(Alg(name)) is Alg(name).get_instance() is algorithm

    headers = json.loads(urlsafe_b64decode(algorithm.default_encoded_headers))
    assert headers == {"alg": name, "typ": "JWT"}
    headers = json.loads(urlsafe_b64decode(algorithm.default_encoded_headers_without_typ))
    assert headers == {"alg": name}


def test_eddsa_is_not_supported():
    for get in (Alg.EdDSA.get_instance, lambda: Alg.get_algorithm("EdDSA")):
        with pytest.raises(AlgorithmNotSupportedError, match="replaced by 'Ed25519'"):
            get()


@pytest.mark.parametrize(
    "name",
    ["none", "None", "", "hs256", "HS256 ", "HS1", "ML_DSA_65", "ml-dsa-65", None, 256],
)
def test_unknown_name(name: str):
    with pytest.raises(InvalidAlgorithmError, match="not a valid JWS algorithm"):
        Alg.get_algorithm(name)


def test_secret_given_as_algorithm_is_not_shown():
    for value in (SECRET_KEY, SECRET_KEY.encode()):
        with pytest.raises(InvalidAlgorithmError) as caught:
            encode({"sub": "me"}, "HS256", value)  # type: ignore[arg-type]
        assert SECRET_KEY[:8] not in str(caught.value)
