"""Keys read from and written as JSON Web Keys."""

import json
import time
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from superjwt import (
    Alg,
    ECKey,
    OctKey,
    OKPKey,
    RSAKey,
    Validation,
    decode,
    encode,
    export_jwk,
    import_jwk,
    jwk_thumbprint,
)
from superjwt.exceptions import (
    InvalidKeyError,
    InvalidPayloadError,
    KeyLengthSecurityWarning,
    SignatureVerificationError,
    SuperJWTError,
)
from superjwt.utils import urlsafe_b64decode, urlsafe_b64encode


# the examples of RFC 7515, RFC 7517, RFC 7638 and RFC 8037
RFC = json.loads((Path(__file__).parent / "vectors" / "rfc_keys.json").read_text())

RSA_KEY = RSAKey.generate(2048)  # a single one for all the algorithms: it takes time
KEYS = {
    alg: RSA_KEY if alg.value in RSAKey.algorithms else alg.get_instance().generate_key()
    for alg in Alg
    if alg != Alg.EdDSA
}
ALGORITHMS = [pytest.param(alg, id=alg.value) for alg in KEYS]
ASYMMETRIC = [pytest.param(alg, id=alg.value) for alg in KEYS if alg.value[:2] != "HS"]
SINGLE_ALGORITHM = [alg for alg in KEYS if alg.value[:2] in ("ES", "Ed", "ML")]


def private_jwk(alg: Alg) -> dict[str, Any]:
    return export_jwk(KEYS[alg], private=True)


def public_jwk(alg: Alg) -> dict[str, Any]:
    return export_jwk(KEYS[alg])


def without(jwk: dict[str, Any], *names: str) -> dict[str, Any]:
    return {name: value for name, value in jwk.items() if name not in names}


def b64(data: bytes) -> str:
    return urlsafe_b64encode(data).decode()


def b64_integer(value: int, size: int | None = None) -> str:
    return b64(value.to_bytes(size or (value.bit_length() + 7) // 8, "big"))


class TestExamplesOfTheRFCs:
    @pytest.mark.parametrize("name", ["HS256", "RS256", "ES256"])
    def test_rfc7515_tokens(self, name):
        example = RFC[f"rfc7515-{name}"]
        key = import_jwk(example["jwk"])
        claims = decode(example["token"], key, name, validation=Validation.DISABLE)
        assert claims.to_dict()["iss"] == "joe"

    def test_rfc7515_token_that_does_not_have_claims(self):
        """Its payload is the text "Payload", which is read after the signature is verified."""
        example = RFC["rfc7515-ES512"]
        key = import_jwk(example["jwk"])
        with pytest.raises(InvalidPayloadError):
            decode(example["token"], key, "ES512")
        with pytest.raises(SignatureVerificationError):
            decode(example["token"].replace(".UGF5", ".UGF6"), key, "ES512")

    def test_rfc7517_public_keys(self):
        elliptic, rsa_key = RFC["rfc7517-public"]["keys"]
        with pytest.raises(InvalidKeyError, match="'use'"):
            import_jwk(elliptic)
        key = import_jwk(without(elliptic, "use"))
        assert isinstance(key, ECKey)
        assert (key.kid, key.alg, key.usable_algorithms) == ("1", None, ("ES256",))
        key = import_jwk(rsa_key)
        assert isinstance(key, RSAKey)
        assert (key.kid, key.alg) == ("2011-04-29", "RS256")

    def test_rfc7517_private_keys(self):
        elliptic, rsa_key = RFC["rfc7517-private"]["keys"]
        for jwk, alg in ((without(elliptic, "use"), Alg.ES256), (rsa_key, Alg.RS256)):
            key = import_jwk(jwk)
            assert decode(encode({"sub": "me"}, key, alg), key, alg).sub == "me"
            assert jwk.items() <= export_jwk(key, private=True).items()

    def test_rfc7517_symmetric_keys(self):
        wrapping, hmac_key = RFC["rfc7517-symmetric"]["keys"]
        with pytest.raises(InvalidKeyError):
            import_jwk(wrapping)
        assert (
            import_jwk(hmac_key).kid == "HMAC key used in JWS spec Appendix A.1 example"
        )

    @pytest.mark.parametrize("name", ["rfc7638", "rfc8037"])
    def test_thumbprints(self, name):
        key = import_jwk(RFC[name]["jwk"])
        assert jwk_thumbprint(key) == RFC[name]["thumbprint"]


class TestRoundTrip:
    @pytest.mark.parametrize("alg", ALGORITHMS)
    def test_private_key(self, alg):
        jwk = private_jwk(alg)
        for given in (jwk, json.dumps(jwk), json.dumps(jwk).encode()):
            key = import_jwk(given)
            assert type(key) is type(KEYS[alg])
            assert export_jwk(key, private=True) == jwk
            token = encode({"sub": "me"}, key, alg)
            assert decode(token, KEYS[alg], alg).sub == "me"

    @pytest.mark.parametrize("alg", ASYMMETRIC)
    def test_public_key(self, alg):
        jwk = public_jwk(alg)
        assert not jwk.keys() & {"d", "p", "q", "dp", "dq", "qi", "k", "priv"}
        assert jwk["use"] == "sig"
        key = import_jwk(jwk)
        assert export_jwk(key) == jwk
        assert decode(encode({"sub": "me"}, KEYS[alg], alg), key, alg).sub == "me"
        assert key.private_key == b""

    @pytest.mark.parametrize("alg", ASYMMETRIC)
    def test_signing_key_loaded_without_its_public_part(self, alg):
        cls = type(KEYS[alg])
        key = cls.import_signing_key(KEYS[alg].private_key)
        assert export_jwk(key) == public_jwk(alg)
        assert jwk_thumbprint(key) == jwk_thumbprint(KEYS[alg])

    def test_keys_whose_numbers_start_with_zero(self):
        """They must be written with all their bytes, about one key in 256 is concerned."""
        tested = set()
        for d in range(1, 1200):
            private_key = ec.derive_private_key(d, ec.SECP256R1())
            numbers = private_key.public_key().public_numbers()
            short = {name for name in "xy" if getattr(numbers, name) < 2**248}
            if short - tested:
                tested |= short
                pem = private_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
                jwk = export_jwk(ECKey.import_key(pem), private=True)
                assert jwk["x"] == b64_integer(numbers.x, 32)
                assert jwk["y"] == b64_integer(numbers.y, 32)
                assert jwk["d"] == b64_integer(d, 32)
                assert export_jwk(import_jwk(jwk), private=True) == jwk
        assert tested == {"x", "y"}

    def test_rsa_private_key_with_d_only(self):
        jwk = without(private_jwk(Alg.RS256), "p", "q", "dp", "dq", "qi")
        key = import_jwk(jwk)
        assert isinstance(key, RSAKey)
        token = encode({"sub": "me"}, key, Alg.RS256)
        assert decode(token, KEYS[Alg.RS256], Alg.RS256).sub == "me"

    def test_other_members_are_ignored(self):
        jwk = {**public_jwk(Alg.ES256), "x5c": ["anything"], "issuer": 1, "iat": None}
        assert export_jwk(import_jwk(jwk)) == public_jwk(Alg.ES256)

    def test_private_members_of_another_type_are_ignored(self):
        for alg, others in (
            (Alg.RS256, {"k": "AA", "priv": "AA"}),
            (Alg.ES256, {"k": "AA", "priv": "AA", "p": "AA"}),
            (Alg.Ed25519, {"k": "AA", "priv": "AA"}),
            (Alg.ML_DSA_65, {"k": "AA", "d": "AA"}),
        ):
            jwk = private_jwk(alg)
            assert export_jwk(import_jwk({**jwk, **others}), private=True) == jwk
        d_only = without(private_jwk(Alg.RS256), "p", "q", "dp", "dq", "qi")
        assert import_jwk({**d_only, "k": "AA"}).usable_algorithms

    def test_any_mapping_is_read(self):
        jwk = MappingProxyType(public_jwk(Alg.ES256))
        assert export_jwk(import_jwk(jwk)) == jwk

    def test_given_dict_is_not_changed(self):
        jwk = private_jwk(Alg.RS256)
        before = json.dumps(jwk)
        import_jwk(jwk)
        assert json.dumps(jwk) == before


class TestRefused:
    @pytest.mark.parametrize(
        "jwk",
        [
            None, 1, [], "", b"", "[]", "null", "{", b"\xff", '{"kty":"oct","kty":"RSA"}',
            '{"kty":NaN}', "{}", {}, {"kty": None}, {"kty": ["RSA"]}, {"kty": "rsa"},
            {"kty": "oct"}, {"kty": "RSA"}, {"kty": "EC"}, {"kty": "OKP"}, {"kty": "AKP"},
            {"kty": "AKP", "alg": "ML-DSA-65"},
            '{"kty":' + "[" * 100_000, {1: 2},
        ],
        ids=repr,
    )  # fmt: skip
    def test_not_a_key(self, jwk):
        with pytest.raises(InvalidKeyError):
            import_jwk(jwk)

    @pytest.mark.parametrize("alg", ALGORITHMS)
    def test_each_member_missing_or_wrong(self, alg):
        """A private JWK with one member changed: never accepted, always the same error."""
        jwk = private_jwk(alg)
        numbers = set(jwk) - {"kid", "alg", "use", "kty", "crv"}
        for name in numbers:
            text = jwk[name]
            wrong: list[Any] = [
                None, 5, [text], b"", text.encode(), "", "!", "é", " " + text, text + " ",
                text + "\n", text + "=", "A", text[:-1] + "*",
            ]  # fmt: skip
            if name != "k":
                wrong += [text[4:], "AQAC", b64(bytes(32))]
                changed = "B" if text[2] == "A" else "A"
                wrong += [text[:2] + changed + text[3:]]
            for value in wrong:
                with pytest.raises(InvalidKeyError):
                    import_jwk({**jwk, name: value})
        for name in numbers | {"kty", "crv"} & set(jwk):
            # without it, the rest is the public key, or a part of a private key
            if name not in ("d", "priv"):
                with pytest.raises(InvalidKeyError):
                    import_jwk(without(jwk, name))

    @pytest.mark.parametrize("alg", [Alg.RS256, Alg.ES256, Alg.Ed25519, Alg.ML_DSA_44])
    def test_public_part_of_another_key(self, alg):
        other = export_jwk(alg.get_instance().generate_key(), private=True)
        for members in ({"n"}, {"x", "y"}, {"d"}, {"pub"}, {"priv"}):
            changes = {name: other[name] for name in members & set(other)}
            if changes:
                with pytest.raises(InvalidKeyError):
                    import_jwk({**private_jwk(alg), **changes})

    def test_rsa_private_part_left_in_a_public_key(self):
        for name in ("p", "q", "dp", "dq", "qi"):
            jwk = {**public_jwk(Alg.RS256), name: private_jwk(Alg.RS256)[name]}
            with pytest.raises(InvalidKeyError, match="no 'd'"):
                import_jwk(jwk)

    def test_rsa_wrong_d_is_refused_quickly(self):
        """The search for the primes took 30 seconds with cryptography 43."""
        jwk = without(private_jwk(Alg.RS256), "p", "q", "dp", "dq", "qi")
        other = RSAKey.generate(2048)
        start = time.process_time()
        for d in (export_jwk(other, private=True)["d"], "AQ", "Ag"):
            with pytest.raises(InvalidKeyError, match="does not match"):
                import_jwk({**jwk, "d": d})
        with pytest.raises(InvalidKeyError):
            import_jwk({**jwk, "n": "AQ"})
        assert time.process_time() - start < 5

    @pytest.mark.parametrize("bits", [2100, 1_000_000])
    def test_rsa_d_longer_than_the_modulus(self, bits):
        """Such a number can be correct, but it took more than ten seconds."""
        jwk = private_jwk(Alg.RS256)
        d, p, q = (int.from_bytes(urlsafe_b64decode(jwk[m].encode())) for m in "dpq")
        d += (p - 1) * (q - 1) << (bits - 2048)
        start = time.process_time()
        with pytest.raises(InvalidKeyError, match="does not match"):
            import_jwk({**without(jwk, "p", "q", "dp", "dq", "qi"), "d": b64_integer(d)})
        assert time.process_time() - start < 5

    @pytest.mark.parametrize("power", [1, 2])
    def test_rsa_modulus_with_a_single_prime(self, power):
        """The search for a second one took more than ten seconds."""
        p = 2**2203 - 1
        d = pow(65537, -1, p ** (power - 1) * (p - 1))
        numbers = {"n": p**power, "e": 65537, "d": d}
        jwk = {name: b64_integer(number) for name, number in numbers.items()}
        start = time.process_time()
        with pytest.raises(InvalidKeyError, match="product of two primes"):
            import_jwk({"kty": "RSA", **jwk})
        assert time.process_time() - start < 5

    def test_rsa_with_more_than_two_primes(self):
        with pytest.raises(InvalidKeyError, match="more than two primes"):
            import_jwk({**private_jwk(Alg.RS256), "oth": []})

    @pytest.mark.parametrize("exponent", [0, 1, 2, 4, 65536])
    def test_rsa_exponent(self, exponent):
        jwk = {**public_jwk(Alg.RS256), "e": b64_integer(exponent, 3)}
        with pytest.raises(InvalidKeyError):
            import_jwk(jwk)

    def test_rsa_number_with_zeros_before_it(self):
        """Some issuers write the sign byte of the number, which changes nothing."""
        jwk = public_jwk(Alg.RS256)
        n = b64(b"\0" + urlsafe_b64decode(jwk["n"].encode()))
        assert export_jwk(import_jwk({**jwk, "n": n})) == jwk

    @pytest.mark.parametrize("alg", [Alg.ES256, Alg.ES384, Alg.ES512, Alg.ES256K])
    def test_point_that_is_not_on_the_curve(self, alg):
        jwk = public_jwk(alg)
        size = len(urlsafe_b64decode(jwk["x"].encode()))
        for x, y in ((jwk["y"], jwk["x"]), (b64(bytes(size)),) * 2):
            with pytest.raises(InvalidKeyError):
                import_jwk({**jwk, "x": x, "y": y})

    @pytest.mark.parametrize("alg", [Alg.ES256, Alg.ES384, Alg.ES512, Alg.ES256K])
    def test_numbers_of_another_size(self, alg):
        """RFC 7518, section 6.2: all the bytes must be there, also the zeros."""
        jwk = private_jwk(alg)
        for name in ("x", "y", "d"):
            data = urlsafe_b64decode(jwk[name].encode())
            for other in (b"\0" + data, data[1:]):
                with pytest.raises(InvalidKeyError, match="bytes long"):
                    import_jwk({**jwk, name: b64(other)})

    @pytest.mark.parametrize(
        ("alg", "curve"),
        [
            (Alg.ES256, "secp256k1"), (Alg.ES256K, "P-256"), (Alg.ES256, "P-384"),
            (Alg.ES256, "p-256"), (Alg.ES256, "secp256r1"), (Alg.ES256, "Ed25519"),
            (Alg.Ed25519, "X25519"), (Alg.Ed448, "X448"), (Alg.Ed25519, "Ed448"),
            (Alg.Ed25519, "P-256"), (Alg.Ed25519, ["Ed25519"]),
        ],
    )  # fmt: skip
    def test_other_curve(self, alg, curve):
        jwk = without({**public_jwk(alg), "crv": curve}, "alg")
        with pytest.raises(InvalidKeyError):
            import_jwk(jwk)

    def test_ed25519_key_of_small_order(self):
        identity = b64((1).to_bytes(32, "little"))
        with pytest.raises(InvalidKeyError, match="small order"):
            import_jwk({"kty": "OKP", "crv": "Ed25519", "x": identity})

    def test_weak_keys(self, rsa_1024_weak_key):
        with pytest.warns(KeyLengthSecurityWarning):
            small = RSAKey.import_key(rsa_1024_weak_key["private_pem"], allow_weak=True)
        for jwk in (export_jwk(small), {"kty": "oct", "k": b64(b"short")}):
            with pytest.raises(InvalidKeyError, match="must be >="):
                import_jwk(jwk)
            with pytest.warns(KeyLengthSecurityWarning):
                import_jwk(jwk, allow_weak=True)

    def test_public_key_as_hmac_secret(self):
        pem = KEYS[Alg.RS256].public_key
        with pytest.raises(InvalidKeyError, match="asymmetric"):
            import_jwk({"kty": "oct", "k": b64(pem)})

    @pytest.mark.parametrize("use", ["enc", "", None, 1, ["sig"]])
    def test_key_for_another_use(self, use):
        with pytest.raises(InvalidKeyError, match="'use'"):
            import_jwk({**public_jwk(Alg.ES256), "use": use})

    @pytest.mark.parametrize(
        "key_ops",
        [None, "verify", b"verify", {"verify": 1}, 5, [], [1], ["encrypt"], ["wrapKey", "deriveKey"],
         ["verify", "verify"]],
        ids=repr,
    )  # fmt: skip
    def test_wrong_key_ops(self, key_ops):
        jwk = {**public_jwk(Alg.ES256), "key_ops": key_ops}
        with pytest.raises(InvalidKeyError):
            import_jwk(jwk)

    @pytest.mark.parametrize("kid", [None, 1, ["a"], b"a", "\ud800"])
    def test_wrong_kid(self, kid):
        with pytest.raises(InvalidKeyError, match="'kid'"):
            import_jwk({**public_jwk(Alg.ES256), "kid": kid})

    @pytest.mark.parametrize(
        ("key", "algorithm"),
        [
            (Alg.ES256, "ES384"), (Alg.ES256, "RS256"), (Alg.ES256, "HS256"),
            (Alg.ES256, "none"), (Alg.ES256, "es256"), (Alg.ES256, ""),
            (Alg.ES256, "ES256K"), (Alg.RS256, "RSA-OAEP"), (Alg.RS256, "ES256"),
            (Alg.Ed25519, "Ed448"), (Alg.Ed25519, "EdDSA"), (Alg.Ed25519, "ML-DSA-44"),
            (Alg.ML_DSA_44, "ML-DSA-65"), (Alg.ML_DSA_44, "ML_DSA_44"),
            (Alg.ML_DSA_44, "ES256"), (Alg.ML_DSA_44, None), (Alg.ML_DSA_44, ["ML-DSA-44"]),
            (Alg.HS256, "A256GCM"), (Alg.HS256, None), (Alg.HS256, 5),
            (Alg.HS256, ["HS256"]),
        ],
    )  # fmt: skip
    def test_algorithm_that_does_not_fit(self, key, algorithm):
        with pytest.raises(InvalidKeyError):
            import_jwk({**private_jwk(key), "alg": algorithm})

    def test_message_for_the_former_name_of_ed25519(self):
        with pytest.raises(InvalidKeyError, match="replaced by 'Ed25519' and 'Ed448'"):
            import_jwk({**public_jwk(Alg.Ed25519), "alg": "EdDSA"})
        with pytest.raises(InvalidKeyError, match="cannot be used with this key"):
            import_jwk({**public_jwk(Alg.ES256), "alg": "EdDSA"})

    def test_secret_too_short_for_its_algorithm(self):
        jwk = {"kty": "oct", "k": b64(b"x" * 32), "alg": "HS512"}
        with pytest.raises(InvalidKeyError, match="HS512"):
            import_jwk(jwk)

    def test_errors_do_not_show_the_private_key(self):
        jwk = private_jwk(Alg.RS256)
        secret = private_jwk(Alg.HS256)
        broken: list[Any] = [
            json.dumps(jwk) + "x",
            json.dumps(jwk).encode() + b"\xff",
            {**jwk, "d": jwk["d"] + "é"},
            {**jwk, "d": jwk["d"] + "="},
            {**jwk, "q": jwk["p"]},
            json.dumps(secret) + "x",
            {**secret, "k": secret["k"] + "="},
            {**secret, "k": secret["k"][:20]},
        ]
        for text in broken:
            with pytest.raises(InvalidKeyError) as caught:
                import_jwk(text)
            assert caught.value.__cause__ is None
            # what a UnicodeError or a JSONDecodeError keep of the text
            for attribute in ("object", "doc"):
                assert not hasattr(caught.value.__context__, attribute)
            for private in (jwk["d"], jwk["p"], secret["k"]):
                assert private[:16] not in str(caught.value)


class TestKeyRules:
    def test_a_key_with_an_algorithm_is_only_used_with_it(self):
        """RFC 8725, section 3.1: one key, one algorithm."""
        key = import_jwk(private_jwk(Alg.RS256))
        assert key.alg is None or key.alg == "RS256"
        key.alg = Alg.RS256
        assert key.alg == "RS256"
        assert type(key.alg) is str
        token = encode({"sub": "me"}, key, Alg.RS256)
        assert decode(token, key, Alg.RS256).sub == "me"
        with pytest.raises(InvalidKeyError, match="only be used with 'RS256'"):
            encode({"sub": "me"}, key, Alg.PS256)
        ps256 = encode({"sub": "me"}, KEYS[Alg.RS256], Alg.PS256)
        with pytest.raises(InvalidKeyError, match="only be used with 'RS256'"):
            decode(ps256, key, Alg.PS256)
        key.alg = None
        assert decode(ps256, key, Alg.PS256).sub == "me"

    def test_key_ops(self):
        for alg in (Alg.HS256, Alg.RS256, Alg.ES256, Alg.Ed25519, Alg.ML_DSA_65):
            jwk = without(private_jwk(alg), "use")
            signer = import_jwk({**jwk, "key_ops": ["sign"]})
            verifier = import_jwk({**jwk, "key_ops": ["verify", "other"]})
            token = encode({"sub": "me"}, signer, alg)
            assert decode(token, verifier, alg).sub == "me"
            with pytest.raises(InvalidKeyError, match="cannot be used to verify"):
                decode(token, signer, alg)
            with pytest.raises(InvalidKeyError, match="cannot be used to sign"):
                encode({"sub": "me"}, verifier, alg)
            assert export_jwk(signer, private=True)["key_ops"] == ["sign"]

    def test_private_key_for_signing_has_a_public_part_for_everyone(self):
        jwk = {**without(private_jwk(Alg.ES256), "use"), "key_ops": ["sign"], "kid": "a"}
        published = export_jwk(import_jwk(jwk))
        assert published == {**public_jwk(Alg.ES256), "kid": "a"}
        token = encode({"sub": "me"}, import_jwk(jwk), Alg.ES256)
        assert decode(token, import_jwk(published), Alg.ES256).sub == "me"

    def test_names_and_algorithms_given_to_a_pem_key(self):
        key = RSAKey.import_key(KEYS[Alg.RS256].private_key)
        assert (key.kid, key.alg, key.key_ops) == (None, None, None)
        assert "alg" not in export_jwk(key)
        key.kid, key.alg = "2026-12", "PS256"
        jwk = export_jwk(key)
        assert (jwk["kid"], jwk["alg"]) == ("2026-12", "PS256")
        key.kid = key.key_ops = None
        assert key.kid is None
        with pytest.raises(InvalidKeyError):
            key.kid = 5  # type: ignore[assignment]
        with pytest.raises(InvalidKeyError):
            key.key_ops = "sign"
        assert RSAKey.import_key(KEYS[Alg.RS256].private_key).alg is None

    @pytest.mark.parametrize("alg", SINGLE_ALGORITHM)
    def test_key_that_only_fits_one_algorithm(self, alg):
        assert KEYS[alg].usable_algorithms == (alg.value,)
        assert public_jwk(alg)["alg"] == alg.value

    def test_algorithms_of_a_secret(self):
        for size, algorithms in (
            (32, ("HS256",)),
            (48, ("HS256", "HS384")),
            (64, ("HS256", "HS384", "HS512")),
        ):
            assert OctKey.import_key(b"x" * size).usable_algorithms == algorithms
        with pytest.warns(KeyLengthSecurityWarning):
            weak = OctKey.import_key(b"x", allow_weak=True)
        assert weak.usable_algorithms == OctKey.algorithms

    def test_curve_that_no_algorithm_uses(self):
        pem = (
            ec.generate_private_key(ec.SECP224R1())
            .public_key()
            .public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        key = ECKey.import_public_key(pem)
        assert key.usable_algorithms == ()
        with pytest.raises(InvalidKeyError, match="secp224r1"):
            export_jwk(key)


class TestSecretsStaySecret:
    def test_hmac_secret_has_no_public_part(self):
        for action in (export_jwk, jwk_thumbprint):
            with pytest.raises(InvalidKeyError, match="no public part"):
                action(KEYS[Alg.HS256])

    @pytest.mark.parametrize("alg", ASYMMETRIC)
    def test_public_key_has_no_private_part(self, alg):
        key = import_jwk(public_jwk(alg))
        with pytest.raises(SuperJWTError, match="private"):
            export_jwk(key, private=True)

    def test_okp_types(self):
        assert isinstance(import_jwk(public_jwk(Alg.Ed448)), OKPKey)

    def test_huge_rsa_key(self):
        public = rsa.RSAPublicNumbers(65537, 2**16384 - 1).public_key()
        pem = public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        assert export_jwk(RSAKey.import_public_key(pem))["e"] == "AQAB"
