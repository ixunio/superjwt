"""ML-DSA keys and tokens (FIPS 204, RFC 9964). The vectors are in test_ml_dsa_vectors.py."""

from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from superjwt import (
    AKPKey,
    Alg,
    ECKey,
    KeySet,
    OctKey,
    OKPKey,
    Validation,
    decode,
    decode_with_key_set,
    encode,
    export_jwk,
    import_jwk,
    inspect,
)
from superjwt.exceptions import (
    AlgorithmMismatchError,
    AlgorithmNotSupportedError,
    HeadersValidationError,
    InvalidKeyError,
    SignatureVerificationError,
    SuperJWTError,
)
from superjwt.utils import urlsafe_b64decode, urlsafe_b64encode

from .tokens import forge


VECTORS = Path(__file__).parent / "vectors"
CLAIMS = {"sub": "me"}
KEY = AKPKey.generate()

# algorithm, sizes in bytes of the public key and of the signature (FIPS 204, table 2)
SIZES = [
    (Alg.ML_DSA_44, 1312, 2420),
    (Alg.ML_DSA_65, 1952, 3309),
    (Alg.ML_DSA_87, 2592, 4627),
]


def write_public_pem(key: Any) -> bytes:
    pem: bytes = key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem


class TestTokens:
    @pytest.mark.parametrize(("alg", "public_size", "signature_size"), SIZES)
    def test_sizes(self, alg, public_size, signature_size):
        key = alg.get_instance().generate_key()
        jwk = export_jwk(key, private=True)
        assert list(jwk) == ["kty", "alg", "pub", "priv", "use"]
        assert len(urlsafe_b64decode(jwk["pub"].encode())) == public_size
        assert len(urlsafe_b64decode(jwk["priv"].encode())) == 32

        token = encode(CLAIMS, key, alg)
        assert inspect(token).headers == {"alg": alg.value, "typ": "JWT"}
        assert len(urlsafe_b64decode(token.rpartition(b".")[2])) == signature_size

    @pytest.mark.parametrize("name", [Alg.ML_DSA_65, "ML-DSA-65"])
    def test_keys_given_as_pem(self, name):
        token = encode(CLAIMS, KEY.private_key, name)
        assert decode(token, KEY.public_key, name).sub == "me"
        assert decode(token, KEY.public_key.decode(), name).sub == "me"

    def test_default_algorithm(self):
        assert KEY.usable_algorithms == ("ML-DSA-65",)

    def test_name_of_the_enum_is_not_the_one_of_a_token(self):
        """Python cannot have a "-" in a name, and RFC 9964 has no "_"."""
        for name in ("ML_DSA_65", "ml-dsa-65", "MLDSA65", "ML-DSA"):
            with pytest.raises(SuperJWTError, match="not a valid"):
                encode(CLAIMS, KEY, name)
            token = forge(CLAIMS, {"alg": name}, KEY, Alg.ML_DSA_65)
            with pytest.raises(HeadersValidationError):
                decode(token, KEY, Alg.ML_DSA_65)
            with pytest.raises(AlgorithmMismatchError):
                decode(token, KEY, Alg.ML_DSA_65, headers_validation=Validation.DISABLE)

    def test_changed_tokens(self):
        head, payload, signature = encode(CLAIMS, KEY, Alg.ML_DSA_65).split(b".")
        raw = urlsafe_b64decode(signature)
        for wrong in (
            b"", raw[:-1], raw + b"\0", raw[1:], bytes(len(raw)), raw[::-1], raw * 2,
        ):  # fmt: skip
            with pytest.raises(SignatureVerificationError):
                token = b".".join((head, payload, urlsafe_b64encode(wrong)))
                decode(token, KEY, Alg.ML_DSA_65)
        with pytest.raises(SignatureVerificationError):
            other = urlsafe_b64encode(b'{"sub":"admin"}')
            decode(b".".join((head, other, signature)), KEY, Alg.ML_DSA_65)
        with pytest.raises(SignatureVerificationError):
            decode(b".".join((head, payload, signature)), AKPKey.generate(), "ML-DSA-65")

    def test_detached_payload(self):
        token = encode(CLAIMS, KEY, Alg.ML_DSA_65, detach_payload=True)
        for payload, is_valid in ((b'{"sub":"me"}', True), (b'{"sub":"you"}', False)):
            if is_valid:
                claims = decode(token, KEY, "ML-DSA-65", with_detached_payload=payload)
                assert claims.sub == "me"
            else:
                with pytest.raises(SignatureVerificationError):
                    decode(token, KEY, "ML-DSA-65", with_detached_payload=payload)


class TestKeyConfusion:
    """RFC 8725, section 3.1: a key is only used with its algorithm."""

    @pytest.mark.parametrize("alg", [alg for alg, *_ in SIZES])
    def test_key_of_another_size(self, alg):
        for other, *_ in SIZES:
            if other == alg:
                continue
            key = AKPKey.generate(other.value)
            message = f"Key for {other.value} cannot be used with {alg.value}"
            token = forge(CLAIMS, {"alg": alg.value}, key, other)
            for given in (key, key.private_key):
                with pytest.raises(InvalidKeyError, match=message):
                    encode(CLAIMS, given, alg)
            for given in (key, key.public_key):
                with pytest.raises(InvalidKeyError, match=message):
                    decode(token, given, alg)

    @pytest.mark.parametrize(
        ("key", "alg"),
        [
            (ECKey.generate("P-256"), Alg.ES256),
            (OKPKey.generate("Ed25519"), Alg.Ed25519),
        ],
    )
    def test_key_of_another_type(self, key, alg):
        for wrong_key, wrong_alg in ((key, Alg.ML_DSA_65), (KEY, alg)):
            token = forge(CLAIMS, {"alg": wrong_alg.value}, KEY, Alg.ML_DSA_65)
            with pytest.raises(InvalidKeyError, match="Key must be an"):
                encode(CLAIMS, wrong_key, wrong_alg)
            with pytest.raises(InvalidKeyError, match="Key must be an"):
                decode(token, wrong_key, wrong_alg)
        with pytest.raises(InvalidKeyError, match="must be an AKP private key"):
            AKPKey.import_key(key.private_key)
        with pytest.raises(InvalidKeyError, match="must be an AKP public key"):
            AKPKey.import_public_key(key.public_key)
        with pytest.raises(InvalidKeyError, match=f"must be an {key.name} private key"):
            type(key).import_key(KEY.private_key)

    def test_public_key_as_hmac_secret(self):
        """The classic attack: whoever has the public key signs with it."""
        for secret in (
            KEY.public_key,
            export_jwk(KEY)["pub"].encode(),
            urlsafe_b64decode(export_jwk(KEY)["pub"].encode()),
        ):
            token = forge({"sub": "admin"}, key=secret)
            with pytest.raises(AlgorithmMismatchError):
                decode(token, KEY, Alg.ML_DSA_65)
            with pytest.raises(InvalidKeyError, match="must be an OctKey"):
                decode(token, KEY, Alg.HS256)
            with pytest.raises(InvalidKeyError, match="as an HMAC secret"):
                decode(token, secret, Alg.HS256)

    def test_public_key_cannot_sign(self):
        for key in (KEY.get_public_key(), import_jwk(export_jwk(KEY))):
            with pytest.raises(InvalidKeyError, match="not have a private part"):
                encode(CLAIMS, key, Alg.ML_DSA_65)
        with pytest.raises(InvalidKeyError, match="Unable to parse AKP private key"):
            encode(CLAIMS, KEY.public_key, Alg.ML_DSA_65)


class TestKeys:
    def test_openssl_key(self):
        """OpenSSL makes both forms of the same key, and cryptography reads the second."""
        with pytest.raises(InvalidKeyError, match="output_formats=seed-only") as caught:
            AKPKey.import_key((VECTORS / "openssl_ml_dsa_44.pem").read_bytes())
        assert "Unable to parse AKP private key" in str(caught.value)
        seed = (VECTORS / "openssl_ml_dsa_44_seed.pem").read_bytes()
        key = AKPKey.import_key(seed)
        assert key.export_private_key_pem() == seed
        assert decode(encode(CLAIMS, key, "ML-DSA-44"), key, "ML-DSA-44").sub == "me"

    def test_key_with_a_password(self):
        pem = KEY._get_private_key_obj().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"password"),
        )
        with pytest.raises(InvalidKeyError, match="encrypted") as caught:
            AKPKey.import_key(pem)
        assert "OpenSSL" not in str(caught.value)

    @pytest.mark.parametrize("start", [bytes(32), b"\x01" * 32])
    @pytest.mark.parametrize(
        ("alg", "public_key_type"),
        [
            (Alg.ML_DSA_44, mldsa.MLDSA44PublicKey),
            (Alg.ML_DSA_65, mldsa.MLDSA65PublicKey),
            (Alg.ML_DSA_87, mldsa.MLDSA87PublicKey),
        ],
    )
    def test_public_key_made_of_zeros(self, alg, public_key_type, start):
        size = dict((name, size) for name, size, _ in SIZES)[alg]
        raw = start + bytes(size - 32)
        pem = write_public_pem(public_key_type.from_public_bytes(raw))
        for allow_weak in (False, True):
            with pytest.raises(InvalidKeyError, match="made of zeros"):
                AKPKey.import_public_key(pem, allow_weak=allow_weak)
        with pytest.raises(InvalidKeyError, match="made of zeros"):
            decode("a.b.c", pem, alg)
        jwk = {"kty": "AKP", "alg": alg, "pub": urlsafe_b64encode(raw).decode()}
        for load in (import_jwk, lambda jwk: KeySet.from_jwks({"keys": [jwk]}, [alg])):
            with pytest.raises(InvalidKeyError, match="made of zeros"):
                load(jwk)

    def test_private_part_left_in_a_jwk(self):
        public, private = export_jwk(KEY), export_jwk(KEY, private=True)
        with pytest.raises(InvalidKeyError, match="but no 'priv'"):
            import_jwk({**public, "d": private["priv"]})
        okp = export_jwk(OKPKey.generate("Ed25519"))
        with pytest.raises(InvalidKeyError, match="but no 'd'"):
            import_jwk({**okp, "priv": private["priv"]})


class TestOldOpenSSL:
    """cryptography can be built with a version of OpenSSL that does not have ML-DSA."""

    @pytest.fixture(autouse=True)
    def without_ml_dsa(self, monkeypatch):
        monkeypatch.setattr(type(backend), "mldsa_supported", lambda self: False)
        with pytest.raises(UnsupportedAlgorithm):
            mldsa.MLDSA65PrivateKey.generate()

    def test_generate(self):
        for generate in (AKPKey.generate, Alg.ML_DSA_65.get_instance().generate_key):
            with pytest.raises(AlgorithmNotSupportedError, match=r"OpenSSL 3\.5"):
                generate()

    def test_jwk(self):
        for private in (False, True):
            with pytest.raises(InvalidKeyError, match="version of cryptography cannot"):
                import_jwk(export_jwk(KEY, private=private))

    def test_other_keys_of_a_published_set(self):
        """A publisher adds an ML-DSA key: the tokens of its other keys are still valid."""
        key, new_key = ECKey.generate("P-256"), AKPKey.import_key(KEY.private_key)
        key.kid, new_key.kid = "a", "b"
        jwks = {"keys": [export_jwk(new_key), export_jwk(key)]}
        key_set = KeySet.from_jwks(jwks, [Alg.ES256, Alg.ML_DSA_65])
        assert [key.kid for key in key_set] == ["a"]
        ((kid, reason),) = key_set.skipped
        assert kid == "b"
        assert "The installed version of cryptography cannot use this JWK" in reason
        assert decode_with_key_set(encode(CLAIMS, key, "ES256"), key_set).sub == "me"


def test_secrets_are_not_as_long_as_a_public_key():
    """Only the exact sizes are refused."""
    for size in (1311, 1313, 1951, 1953, 2591, 2593):
        assert OctKey.import_key(b"\xaa" * size).private_key == b"\xaa" * size
