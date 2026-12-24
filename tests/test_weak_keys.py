"""A key that does not protect anything is refused when it is imported."""

import base64
import secrets
import warnings

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, padding, rsa

from superjwt import (
    AKPKey,
    Alg,
    ECKey,
    OctKey,
    OKPKey,
    RSAKey,
    decode,
    encode,
    import_jwk,
)
from superjwt.exceptions import (
    InvalidKeyError,
    KeyLengthSecurityWarning,
    SignatureVerificationError,
)
from superjwt.utils import urlsafe_b64encode

from .tokens import forge


RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
MODULUS = RSA_KEY.public_key().public_numbers().n
P448 = 2**448 - 2**224 - 1
HMAC_SIZES = [("HS256", 32), ("HS384", 48), ("HS512", 64)]


def import_key_as_jwk(secret: bytes, allow_weak: bool) -> OctKey:
    jwk = {"kty": "oct", "k": urlsafe_b64encode(secret).decode()}
    return import_jwk(jwk, allow_weak=allow_weak)


def der(tag: int, content: bytes) -> bytes:
    size = len(content)
    length = (
        bytes([size])
        if size < 128
        else bytes([0x82]) + size.to_bytes(2, "big")  # enough for the keys used here
    )
    return bytes([tag]) + length + content


def rsa_public_pem(modulus: int, exponent: int) -> bytes:
    """Write the public key by hand: the recent versions of cryptography refuse to do it."""

    def integer(value: int) -> bytes:
        return der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))

    numbers = der(0x30, integer(modulus) + integer(exponent))
    rsa_encryption = bytes.fromhex("300d06092a864886f70d0101010500")
    spki = der(0x30, rsa_encryption + der(0x03, b"\0" + numbers))
    body = base64.encodebytes(spki)
    return b"-----BEGIN PUBLIC KEY-----\n" + body + b"-----END PUBLIC KEY-----\n"


def test_handwritten_public_key_is_correct():
    private_pem = RSA_KEY.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    token = encode({"sub": "me"}, private_pem, Alg.RS256)
    assert decode(token, rsa_public_pem(MODULUS, 65537), Alg.RS256).sub == "me"


class TestHMAC:
    @pytest.mark.parametrize("size", [1, 5, 14, 31])
    @pytest.mark.parametrize(
        "load",
        [OctKey.import_key, OctKey.import_signing_key, OctKey.import_verifying_key],
    )
    def test_short_secret_is_refused(self, load, size):
        with pytest.raises(InvalidKeyError, match=rf"{size * 8} bits.*>= 256 bits"):
            load(b"x" * size)

    @pytest.mark.parametrize(("name", "size"), HMAC_SIZES)
    def test_secret_must_be_as_long_as_the_hash(self, name, size):
        algorithm = Alg(name)
        claims = {"sub": "me"}
        long_enough = b"x" * size
        token = encode(claims, long_enough, algorithm)
        assert decode(token, long_enough, algorithm).sub == "me"

        too_short = b"x" * (size - 1)
        for action in (
            lambda: encode(claims, too_short, algorithm),
            lambda: decode(token, too_short, algorithm),
        ):
            with pytest.raises(InvalidKeyError, match=rf">= {size * 8} bits"):
                action()

    @pytest.mark.parametrize(("name", "size"), HMAC_SIZES)
    def test_generated_secret_is_long_enough(self, name, size):
        algorithm = Alg(name).get_instance()
        algorithm.check_key(algorithm.generate_key())
        algorithm.check_key(OctKey.generate(size, human_readable=False))

    def test_generating_a_short_secret_is_refused(self):
        with pytest.raises(InvalidKeyError):
            OctKey.generate(16, human_readable=False)

    @pytest.mark.parametrize(
        "load",
        [OctKey.import_key, OctKey.import_signing_key, OctKey.import_verifying_key],
    )
    def test_short_secret_can_be_kept_on_purpose(self, load):
        with pytest.warns(KeyLengthSecurityWarning, match="40 bits") as warned:
            key = load(b"short", allow_weak=True)
        assert len(warned) == 1
        for name, _ in HMAC_SIZES:
            algorithm = Alg(name)
            assert decode(encode({"sub": "me"}, key, algorithm), key, algorithm).sub

    @pytest.mark.parametrize(
        "load",
        [
            lambda: OctKey.import_key(b"short", allow_weak=True),
            lambda: OctKey.import_verifying_key(b"short", allow_weak=True),
            lambda: import_jwk({"kty": "oct", "k": "c2hvcnQ"}, allow_weak=True),
        ],
    )
    def test_warning_names_the_line_of_the_caller(self, load):
        with pytest.warns(KeyLengthSecurityWarning) as warned:
            load()
        assert warned[0].filename == __file__

    def test_no_warning_for_a_good_secret(self):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            OctKey.import_key(b"x" * 32)
            OctKey.import_key(b"x" * 32, allow_weak=True)

    def test_secret_that_begins_like_a_key(self):
        """'M' is the first letter of a DER key in Base64: such a secret is still a secret."""
        for text in (
            "M" * 40,
            "M-secret-with-dashes-and_underscores_",
            "Mot de passe, 32!" * 3,
        ):
            assert OctKey.import_key(text).private_key == text.encode()


class TestRSA:
    @pytest.mark.parametrize("load", [RSAKey.import_key, RSAKey.import_private_key])
    def test_small_private_key_is_refused(self, load, rsa_1024_weak_key):
        with pytest.raises(InvalidKeyError, match=r"1024 bits.*>= 2048 bits"):
            load(rsa_1024_weak_key["private_pem"])

    def test_small_public_key_is_refused(self, rsa_1024_weak_key):
        for load in (RSAKey.import_public_key, RSAKey.import_verifying_key):
            with pytest.raises(InvalidKeyError, match=r"1024 bits.*>= 2048 bits"):
                load(rsa_1024_weak_key["public_pem"])

    def test_small_key_is_refused_by_encode_and_decode(self, rsa_1024_weak_key):
        with pytest.raises(InvalidKeyError):
            encode({"sub": "me"}, rsa_1024_weak_key["private_pem"], Alg.RS256)
        with pytest.raises(InvalidKeyError):
            decode("a.b.c", rsa_1024_weak_key["public_pem"], Alg.RS256)

    def test_small_key_can_be_kept_on_purpose(self, rsa_1024_weak_key):
        with pytest.warns(KeyLengthSecurityWarning, match="1024 bits") as warned:
            key = RSAKey.import_key(rsa_1024_weak_key["private_pem"], allow_weak=True)
        assert [w.filename for w in warned] == [__file__]
        with pytest.warns(KeyLengthSecurityWarning):
            public = RSAKey.import_verifying_key(
                rsa_1024_weak_key["public_pem"], allow_weak=True
            )
        token = encode({"sub": "me"}, key, Alg.RS256)
        assert decode(token, public, Alg.RS256).sub == "me"
        # the padding and the hash do not fit in 1024 bits
        with pytest.raises(InvalidKeyError, match="too small for PS512"):
            encode({"sub": "me"}, key, Alg.PS512)
        with pytest.raises(SignatureVerificationError):
            decode(forge({}, {"alg": "PS512"}), public, Alg.PS512)

    def test_tiny_key_that_cannot_hold_the_hash(self):
        pem = rsa_public_pem(MODULUS >> 1536 | 1, 65537)  # 512 bits
        with pytest.warns(KeyLengthSecurityWarning, match="512 bits"):
            key = RSAKey.import_public_key(pem, allow_weak=True)
        with pytest.raises(InvalidKeyError, match="too small for PS512"):
            decode(forge({}, {"alg": "PS512"}), key, Alg.PS512)

    def test_generating_a_small_key_is_refused(self):
        for generate in (RSAKey.generate, Alg.RS256.get_instance().generate_key):
            with pytest.raises(InvalidKeyError, match="2048 bits or more"):
                generate(1024)

    def test_size_of_a_generated_key(self):
        for generate in (RSAKey.generate, Alg.RS256.get_instance().generate_key):
            assert generate()._get_public_key_obj().key_size == 3072
            assert generate(2048)._get_public_key_obj().key_size == 2048

    @pytest.mark.parametrize("allow_weak", [False, True])
    @pytest.mark.parametrize(
        ("modulus", "exponent"),
        [(MODULUS, 1), (MODULUS, 2), (MODULUS, 65536), (MODULUS - 1, 65537)],
        ids=["e=1", "e=2", "e=65536", "even-modulus"],
    )
    def test_invalid_numbers_are_always_refused(self, modulus, exponent, allow_weak):
        with pytest.raises(InvalidKeyError):
            RSAKey.import_public_key(
                rsa_public_pem(modulus, exponent), allow_weak=allow_weak
            )

    def test_token_forged_for_an_exponent_of_one(self):
        """With e=1 the signature is the padded hash itself: no private key is needed."""
        signing_input = b".".join(
            urlsafe_b64encode(part) for part in (b'{"alg":"RS256"}', b'{"sub":"admin"}')
        )
        signature = RSA_KEY.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        padded_hash = pow(int.from_bytes(signature, "big"), 65537, MODULUS)
        forged = (
            signing_input + b"." + urlsafe_b64encode(padded_hash.to_bytes(256, "big"))
        )
        with pytest.raises(InvalidKeyError):
            decode(forged, rsa_public_pem(MODULUS, 1), Alg.RS256)

    def test_exponent_of_three_is_valid(self):
        RSAKey.import_public_key(rsa_public_pem(MODULUS, 3))


def ed25519_pem(raw: bytes) -> bytes:
    key = ed25519.Ed25519PublicKey.from_public_bytes(raw)
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


class TestSmallOrder:
    """The points whose multiples are only a few points: a signature made of one of them can
    be correct for a message that nobody signed."""

    P = 2**255 - 19
    D = -121665 * pow(121666, -1, P) % P
    Y8 = 0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826
    SMALL = (0, 1, P - 1, P, P + 1, Y8, P - Y8)

    def add(self, a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
        (x1, y1), (x2, y2), p = a, b, self.P
        k = self.D * x1 * x2 * y1 * y2
        return (
            (x1 * y2 + x2 * y1) * pow(1 + k, -1, p) % p,
            (y1 * y2 + x1 * x2) * pow(1 - k, -1, p) % p,
        )

    def test_list_of_points_is_complete(self):
        """There are exactly 8 points whose order divides 8, the cofactor of the curve."""
        p, points = self.P, set()
        for y in {y % p for y in self.SMALL}:
            x2 = (y * y - 1) * pow(self.D * y * y + 1, -1, p) % p
            x = pow(x2, (p + 3) // 8, p)
            if x * x % p != x2:
                x = x * pow(2, (p - 1) // 4, p) % p
            assert x * x % p == x2
            points |= {(x, y), (-x % p, y)}
        assert len(points) == 8
        for point in points:
            for _ in range(3):
                point = self.add(point, point)
            assert point == (0, 1)

    @pytest.mark.parametrize("sign", [0, 1])
    @pytest.mark.parametrize("y", SMALL)
    def test_ed25519(self, y, sign):
        pem = ed25519_pem((y | sign << 255).to_bytes(32, "little"))
        with pytest.raises(InvalidKeyError):
            OKPKey.import_public_key(pem)
        with pytest.raises(InvalidKeyError):
            OKPKey.import_public_key(pem, allow_weak=True)

    @pytest.mark.parametrize("sign", [b"\0", b"\x80"])
    @pytest.mark.parametrize("y", [0, 1, P448 - 1, P448, P448 + 1])
    def test_ed448(self, y, sign):
        try:
            key = ed448.Ed448PublicKey.from_public_bytes(y.to_bytes(56, "little") + sign)
        except ValueError:
            return
        pem = key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with pytest.raises(InvalidKeyError):
            OKPKey.import_public_key(pem)

    def test_token_forged_without_a_private_key(self):
        identity = (1).to_bytes(32, "little")
        forged = b".".join(
            urlsafe_b64encode(part)
            for part in (b'{"alg":"Ed25519"}', b'{"sub":"admin"}', identity + bytes(32))
        )
        with pytest.raises(InvalidKeyError):
            decode(forged, ed25519_pem(identity), Alg.Ed25519)

    def test_normal_keys(self):
        for _ in range(50):
            for curve in ("Ed25519", "Ed448"):
                pem = OKPKey.generate(curve).public_key
                assert OKPKey.import_public_key(pem).public_key == pem


class TestImport:
    @pytest.mark.parametrize("allow_weak", ["false", "", 1, 0, None])
    def test_allow_weak_must_be_a_bool(self, allow_weak):
        """A text read from the environment is true, whatever it says."""
        for load in (OctKey.import_key, OctKey.import_signing_key, import_key_as_jwk):
            with pytest.raises(TypeError, match="allow_weak must be a bool"):
                load(b"x" * 40, allow_weak=allow_weak)

    @pytest.mark.parametrize("cls", [OctKey, RSAKey, ECKey, OKPKey, AKPKey])
    @pytest.mark.parametrize("value", [1, ["a"], bytearray(b"x" * 32), object()])
    def test_key_of_another_type(self, cls, value):
        for load in (cls.import_key, cls.import_signing_key, cls.import_verifying_key):
            with pytest.raises(TypeError, match="Key must be bytes or str, not"):
                load(value)

    @pytest.mark.parametrize("cls", [OctKey, RSAKey, ECKey, OKPKey, AKPKey])
    @pytest.mark.parametrize("value", [b"", ""])
    def test_empty_key(self, cls, value):
        for load in (cls.import_key, cls.import_signing_key, cls.import_verifying_key):
            with pytest.raises(InvalidKeyError):
                load(value)

    @pytest.mark.parametrize("cls", [OctKey, RSAKey, ECKey, OKPKey, AKPKey])
    def test_missing_key(self, cls):
        with pytest.raises(InvalidKeyError, match="No key"):
            cls.import_key()

    @pytest.mark.parametrize("algorithm", [Alg.HS256, Alg.ES256])
    def test_empty_key_in_encode_and_decode(self, algorithm):
        """An environment variable that is not set must not become the key."""
        with pytest.raises(InvalidKeyError):
            encode({"sub": "me"}, "", algorithm)
        with pytest.raises(InvalidKeyError):
            decode("a.b.c", "", algorithm)

    @pytest.mark.parametrize("derive_public_key", [True, False])
    @pytest.mark.parametrize(
        "algorithm", [Alg.RS256, Alg.ES256, Alg.Ed25519, Alg.ML_DSA_44]
    )
    def test_public_key_must_match(self, algorithm, derive_public_key):
        first = algorithm.get_instance().generate_key()
        second = algorithm.get_instance().generate_key()
        with pytest.raises(InvalidKeyError, match="does not match"):
            type(first).import_key(
                first.private_key, second.public_key, derive_public_key=derive_public_key
            )
        pair = type(first).import_key(
            first.private_key, first.public_key, derive_public_key=derive_public_key
        )
        assert pair.public_key == first.public_key
        assert decode(encode({"sub": "me"}, pair, algorithm), pair, algorithm).sub == "me"

    @pytest.mark.parametrize(
        "algorithm", [Alg.RS256, Alg.ES256, Alg.Ed25519, Alg.ML_DSA_44]
    )
    def test_public_key_exported_from_a_private_key(self, algorithm):
        key = algorithm.get_instance().generate_key()
        signing_key = type(key).import_signing_key(key.private_key)
        assert signing_key.public_key == b""
        assert signing_key.export_public_key_pem() == key.export_public_key_pem()


def test_random_secrets_are_accepted():
    for _ in range(300):
        OctKey.import_key(secrets.token_bytes(32))
        OctKey.import_key(secrets.token_urlsafe(32))
        OctKey.import_key(base64.b64encode(secrets.token_bytes(48)))
