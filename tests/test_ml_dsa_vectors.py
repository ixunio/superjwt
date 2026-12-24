"""The vectors of jose-pq-interop, which has the examples of RFC 9964 and many tokens and
keys that must be refused. They are the ones used to review ML-DSA in other libraries."""

import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from superjwt import (
    AKPKey,
    Alg,
    KeySet,
    Validation,
    decode,
    decode_with_key_set,
    encode,
    import_jwk,
    jwk_thumbprint,
)
from superjwt.exceptions import (
    AlgorithmMismatchError,
    HeadersValidationError,
    InvalidKeyError,
    InvalidPayloadError,
    InvalidTokenError,
    SignatureVerificationError,
    SuperJWTError,
)
from superjwt.utils import urlsafe_b64decode


PATH = Path(__file__).parent / "vectors" / "ml_dsa_jose.json"
VECTORS = {vector["id"]: vector for vector in json.loads(PATH.read_text())["vectors"]}
ML_DSA = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")

# why each kind of token and key is refused: not for another reason than its fault
REASONS: dict[str, tuple[type[SuperJWTError], str]] = {
    **dict.fromkeys(
        (
            "sig-bitflip", "sig-truncated", "sig-extended", "sig-empty", "wrong-key",
            "payload-modified", "payload-only-signed", "nonempty-ctx", "hashmldsa",
        ),
        (SignatureVerificationError, "Signature verification failed"),
    ),
    **dict.fromkeys(
        ("sig-padded", "sig-excess-padding"),
        (InvalidTokenError, "Signature is not valid Base64url"),
    ),
    **dict.fromkeys(
        (
            "alg-hs256-raw", "alg-hs256-b64", "header-alg-mismatch",
            "other-paramset-token", "akp-key-eddsa-token",
        ),
        (AlgorithmMismatchError, "does not match expected 'ML-DSA-"),
    ),
    "alg-none": (HeadersValidationError, "'none' is not a valid algorithm"),
    "unknown-crit": (HeadersValidationError, "'crit' header lists 'x-pq'"),
    **dict.fromkeys(
        ("public-contains-priv", "verify-with-priv-in-jwks"),
        (InvalidKeyError, "private part"),
    ),
    "ec-key-with-mldsa-alg": (InvalidKeyError, "'ML-DSA-44' cannot be used with this"),
    **dict.fromkeys(
        (
            "public-missing-alg", "public-alg-unknown", "public-alg-lowercase",
            "public-alg-eddsa", "private-missing-alg", "private-alg-unknown",
        ),
        (InvalidKeyError, "unsupported 'alg'"),
    ),
    "public-kty-lowercase": (InvalidKeyError, "unsupported type 'kty'"),
    "public-kty-okp": (InvalidKeyError, "unsupported 'crv'"),
    **dict.fromkeys(
        (
            "public-missing-pub", "public-pub-empty", "public-pub-not-string",
            "private-missing-pub",
        ),
        (InvalidKeyError, "'pub' must be a non-empty string"),
    ),
    **dict.fromkeys(
        (
            "public-pub-short", "public-pub-long", "public-pub-of-mldsa44",
            "private-pub-short",
        ),
        (InvalidKeyError, r"'pub' must be \d+ bytes long"),
    ),
    **dict.fromkeys(
        ("public-pub-padded", "public-pub-std-alphabet", "public-pub-excess-padding"),
        (InvalidKeyError, "'pub' is not valid Base64url"),
    ),
    **dict.fromkeys(
        ("private-seed-31", "private-seed-33", "private-expanded"),
        (InvalidKeyError, "'priv' must be 32 bytes long"),
    ),
    "private-seed-pub-mismatch": (InvalidKeyError, "does not match its private key"),
}  # fmt: skip


def get_reason(name: str) -> tuple[type[SuperJWTError], str]:
    for start in ("neg-", "mldsa44-", "mldsa65-", "mldsa87-"):
        name = name.removeprefix(start)
    return REASONS[name]


def select(operation: str, *, refused: bool) -> list[Any]:
    return [
        pytest.param(vector, id=name)
        for name, vector in VECTORS.items()
        if vector["op"] == operation and (vector["expected"] == "reject") == refused
    ]


def read_published_key(jwk: dict[str, Any]) -> KeySet:
    return KeySet.from_jwks({"keys": [jwk]}, ML_DSA)


def check_no_secret(jwk: dict[str, Any], *shown: object) -> None:
    """A private key must not be in a text that ends in a log."""
    private = jwk.get("priv")
    if private is not None:
        raw = urlsafe_b64decode(private.encode())
        for text in (f"{value} {value!r}" for value in shown):
            assert private not in text
            assert raw.hex() not in text
            assert repr(raw)[2:-1] not in text


def test_number_of_vectors():
    """No vector is left out by the tests below."""
    tested = [
        *(select(name, refused=True) for name in ("verify", "import_public")),
        select("import_private", refused=True),
        *(select(name, refused=False) for name in ("verify", "import_public")),
        *(
            select(name, refused=False)
            for name in ("import_private", "thumbprint", "sign")
        ),
    ]
    assert sum(len(vectors) for vectors in tested) == len(VECTORS) == 148
    assert all(tested)


@pytest.mark.parametrize("vector", select("verify", refused=False))
def test_token(vector):
    key, key_set = import_jwk(vector["jwk"]), read_published_key(vector["jwk"])
    (algorithm,) = vector["allowed_algs"]
    if vector["payload_is_json_object"]:
        assert decode(vector["jws"], key, algorithm, validation=Validation.DISABLE)
        assert decode_with_key_set(
            vector["jws"], key_set, validation=Validation.DISABLE
        ).to_dict()
        return
    # the examples of the RFC sign a text, which is read after the signature is verified
    with pytest.raises(InvalidPayloadError, match="not valid JSON"):
        decode(vector["jws"], key, algorithm)
    with pytest.raises(InvalidPayloadError, match="not valid JSON"):
        decode_with_key_set(vector["jws"], key_set)


@pytest.mark.parametrize("vector", select("verify", refused=True))
def test_token_that_must_be_refused(vector):
    error, message = get_reason(vector["id"])
    with pytest.raises(error, match=message) as caught:
        decode_with_key_set(vector["jws"], read_published_key(vector["jwk"]))
    check_no_secret(vector["jwk"], caught.value)

    if "priv" in vector["jwk"]:  # only a published key must not have it
        return
    # whichever algorithm the application asks for
    key = import_jwk(vector["jwk"])
    for algorithm in vector["allowed_algs"]:
        with pytest.raises(SuperJWTError):
            decode(vector["jws"], key, algorithm)


@pytest.mark.parametrize("vector", select("import_public", refused=False))
def test_public_key(vector):
    key = import_jwk(vector["jwk"])
    assert isinstance(key, AKPKey)
    assert key.alg == vector["jwk"]["alg"]
    assert not key.has_private_part
    assert len(read_published_key(vector["jwk"])) == 1


@pytest.mark.parametrize("vector", select("import_public", refused=True))
def test_public_key_that_must_be_refused(vector):
    error, message = get_reason(vector["id"])
    with pytest.raises(error, match=message) as caught:
        read_published_key(vector["jwk"])
    check_no_secret(vector["jwk"], caught.value)
    if "priv" not in vector["jwk"]:
        with pytest.raises(error, match=message):
            import_jwk(vector["jwk"])


@pytest.mark.parametrize("vector", select("import_private", refused=False))
def test_private_key(vector):
    key = import_jwk(vector["jwk"])
    assert isinstance(key, AKPKey)
    assert key.has_private_part
    check_no_secret(vector["jwk"], key, KeySet([key]))
    token = encode({"sub": "me"}, key, vector["jwk"]["alg"])
    assert decode_with_key_set(token, KeySet([key])).sub == "me"


@pytest.mark.parametrize("vector", select("import_private", refused=True))
def test_private_key_that_must_be_refused(vector):
    error, message = get_reason(vector["id"])
    with pytest.raises(error, match=message) as caught:
        import_jwk(vector["jwk"])
    check_no_secret(
        vector["jwk"], caught.value, caught.value.__cause__, caught.value.__context__
    )


@pytest.mark.parametrize("vector", select("thumbprint", refused=False))
def test_thumbprint(vector):
    assert jwk_thumbprint(import_jwk(vector["jwk"])) == vector["expected"]


@pytest.mark.parametrize("vector", select("sign", refused=False))
def test_signature_is_verified_by_cryptography(vector):
    jwk, payload = vector["jwk"], urlsafe_b64decode(vector["payload_b64"].encode())
    token = encode(json.loads(payload), import_jwk(jwk), jwk["alg"])
    signing_input, _, signature = token.rpartition(b".")
    headers, _, signed_payload = signing_input.partition(b".")
    assert json.loads(urlsafe_b64decode(headers))["alg"] == jwk["alg"]
    assert json.loads(urlsafe_b64decode(signed_payload)) == json.loads(payload)

    public_key_type = {
        "ML-DSA-44": mldsa.MLDSA44PublicKey,
        "ML-DSA-65": mldsa.MLDSA65PublicKey,
        "ML-DSA-87": mldsa.MLDSA87PublicKey,
    }[jwk["alg"]]
    public_key = public_key_type.from_public_bytes(urlsafe_b64decode(jwk["pub"].encode()))
    public_key.verify(urlsafe_b64decode(signature), signing_input, context=b"")


def test_every_algorithm_of_the_vectors_is_supported():
    assert set(ML_DSA) == {alg.value for alg in Alg if alg.name.startswith("ML_DSA")}
