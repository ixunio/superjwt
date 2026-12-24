"""The tokens of Project Wycheproof, which are made to find known faults in libraries.

Their payloads are texts, not claims. So an InvalidPayloadError for a payload that is not JSON
means that the signature was accepted, as nothing is read from a payload before that.
"""

import json
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from superjwt import KeySet, Validation, decode_with_key_set, import_jwk
from superjwt.exceptions import InvalidPayloadError, SuperJWTError


VECTORS = Path(__file__).parent / "vectors"

# SuperJWT refuses what these cases would accept
REFUSED_ON_PURPOSE = {
    ("signature", 346): "the key is for PS256 and the token says PS384",
    ("signature", 347): "the 'alg' of the key is 'ES521', which does not exist",
    ("signature", 349): "'key_ops' is ['sign, verify'], a single wrong text",
    ("signature", 350): "the key is for PS256 and the token says PS384",
    ("signature", 351): "the 'alg' of the key is 'ES521', which does not exist",
    ("signature", 372): "there is a '?' in the headers",
    ("signature", 373): "there is a '?' in the payload",
    **{
        ("signature", number): "the payload is empty, which is never a set of claims"
        for number in (259, 264, 268, 272, 320, 325)
    },
}
ACCEPTED = {
    # the same token as a correct one: the padding that it should have is not in the file
    ("signature", 367): "no difference with a correct token",
    ("signature", 370): "no difference with a correct token",
    # keys made by some chips before 2017 (CVE-2017-15361): SuperJWT does not look for them
    ("key", 7): "the factors of the RSA key can be found",
}


def load() -> list[Any]:
    cases = []
    for name in ("signature", "key"):
        path = VECTORS / f"wycheproof_json_web_{name}.json"
        for group in json.loads(path.read_text())["testGroups"]:
            keys = group.get("private") or group.get("public")
            for test in group["tests"]:
                label = f"{name}-{test['tcId']}-{group['comment']}-{test['comment']}"
                cases.append(pytest.param((name, test["tcId"]), keys, test, id=label))
    return cases


@cache
def read_keys(text: str) -> KeySet:
    """Read the keys of a group, once for all its tokens: an RSA private key takes time."""
    keys = json.loads(text)
    return KeySet([import_jwk(jwk) for jwk in keys.get("keys", [keys])])


def is_signature_accepted(keys: dict[str, Any], token: str) -> bool:
    try:
        decode_with_key_set(
            token,
            read_keys(json.dumps(keys)),
            validation=Validation.DISABLE,
            headers_validation=Validation.DISABLE,
        )
    except InvalidPayloadError as e:
        return "not valid JSON" in str(e) or "not a JSON object" in str(e)
    except SuperJWTError:
        return False
    return True


@pytest.mark.parametrize(("case", "keys", "test"), load())
def test_wycheproof(case, keys, test):
    expected = test["result"] == "valid"
    if case in REFUSED_ON_PURPOSE:
        assert expected
        expected = False
    if case in ACCEPTED:
        assert not expected
        expected = True
    assert is_signature_accepted(keys, test["jws"]) == expected


def test_number_of_cases():
    assert len(load()) == 401 + 26
