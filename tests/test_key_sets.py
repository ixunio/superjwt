"""A token names its key, and only the set decides what this key is and how it is used."""

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any

import pytest

from superjwt import (
    AKPKey,
    Alg,
    ECKey,
    JOSEHeader,
    JWTClaims,
    KeySet,
    OctKey,
    OKPKey,
    RSAKey,
    SkippedKey,
    Validation,
    ValidationConfig,
    decode,
    decode_with_key_set,
    encode,
    export_jwk,
    inspect,
)
from superjwt.exceptions import (
    AlgorithmMismatchError,
    ClaimsValidationError,
    HeadersValidationError,
    InvalidAlgorithmError,
    InvalidHeadersError,
    InvalidKeyError,
    InvalidTokenError,
    KeyLengthSecurityWarning,
    SignatureVerificationError,
    SizeExceededError,
    SuperJWTError,
    UnknownKeyError,
)
from superjwt.keyset import MAX_PUBLISHED_KEYS
from superjwt.utils import urlsafe_b64encode

from .tokens import forge


RSA = RSAKey.generate(2048)
OTHER_RSA = RSAKey.generate(2048)
CLAIMS = {"sub": "me"}


def named(key: Any, kid: str | None, alg: str | None = None) -> Any:
    """Make a copy of a key with a name and an algorithm."""
    copy = type(key).import_key(key.private_key or None, key.public_key or None)
    copy.kid, copy.alg = kid, alg
    return copy


def published(key: Any, **members: Any) -> dict[str, Any]:
    return {**export_jwk(key), **members}


class TestOwnKeys:
    def test_each_token_is_verified_with_the_key_it_names(self):
        keys = [
            named(RSA, "rsa", "RS256"),
            named(RSA, "pss", "PS256"),
            named(OTHER_RSA, "other", "RS256"),
            named(ECKey.generate("P-256"), "ec"),
            named(OKPKey.generate("Ed25519"), "ed"),
            named(AKPKey.generate(), "ml"),
        ]
        key_set = KeySet(keys)
        assert len(key_set) == 6
        assert [key.kid for key in key_set] == ["rsa", "pss", "other", "ec", "ed", "ml"]
        for key in keys:
            token = encode(CLAIMS, key, key.usable_algorithms[0])
            assert inspect(token).headers["kid"] == key.kid
            assert decode_with_key_set(token, key_set).sub == "me"
            assert decode_with_key_set(token.decode(), key_set).sub == "me"

    def test_hmac_secrets_can_be_rotated(self):
        old = named(OctKey.generate(64), "2025", "HS256")
        new = named(OctKey.generate(64), "2026", "HS512")
        key_set = KeySet([new, old])
        for key, alg in ((old, Alg.HS256), (new, Alg.HS512)):
            assert decode_with_key_set(encode(CLAIMS, key, alg), key_set).sub == "me"
        with pytest.raises(UnknownKeyError):
            decode_with_key_set(encode(CLAIMS, old, Alg.HS256), KeySet([new]))

    def test_single_key_does_not_need_a_name(self):
        key = ECKey.generate("P-256")
        token = encode(CLAIMS, key, Alg.ES256)
        assert decode_with_key_set(token, KeySet([key])).sub == "me"
        assert decode_with_key_set(token, KeySet([named(key, "a")])).sub == "me"

    @pytest.mark.parametrize(
        ("keys", "reason"),
        [
            ([], "no key"),
            (["secret"], "made of keys"),
            ([ECKey.generate("P-256"), named(RSA, "a", "RS256")], "no 'kid'"),
            ([named(RSA, "a", "RS256"), named(RSA, "a", "PS256")], "Several keys"),
            ([named(RSA, "a")], "single algorithm"),
            ([OctKey.generate(64)], "single algorithm"),
            (
                [named(RSA, "a", "RS256"), named(OctKey.generate(32), "b", "HS256")],
                "both",
            ),
        ],
        ids=lambda value: value if isinstance(value, str) else "",
    )
    def test_faults(self, keys, reason):
        with pytest.raises(InvalidKeyError, match=reason):
            KeySet(keys)

    def test_private_part_is_not_kept(self):
        signer = RSAKey.import_signing_key(RSA.private_key)
        signer.kid, signer.alg, signer.key_ops = "a", "RS256", ["sign"]
        key_set = KeySet([signer])
        token = encode(CLAIMS, signer, Alg.RS256)
        assert decode_with_key_set(token, key_set).sub == "me"
        (key,) = key_set
        assert key.private_key == b""
        with pytest.raises(SuperJWTError, match="private"):
            encode(CLAIMS, key, Alg.RS256)
        document = key_set.to_jwks()
        assert document == {"keys": [published(RSA, kid="a", alg="RS256")]}
        assert not {"d", "p", "q", "dp", "dq", "qi"} & document["keys"][0].keys()

    def test_changing_a_key_does_not_change_the_set(self):
        key = named(RSA, "a", "RS256")
        key_set = KeySet([key])
        token = encode(CLAIMS, key, Alg.RS256)
        key.kid, key.alg = "b", "PS256"
        assert decode_with_key_set(token, key_set).sub == "me"
        with pytest.raises(UnknownKeyError):
            decode_with_key_set(encode(CLAIMS, key, Alg.PS256), key_set)

    @pytest.mark.parametrize(
        "key", [RSAKey.import_public_key(RSA.public_key), OctKey.generate(32)]
    )
    def test_the_set_has_its_own_keys(self, key):
        algorithm, other = ("RS256", "PS256") if key.name == "RSA" else ("HS256", "HS512")
        key_set = KeySet([named(key, "a", algorithm)])
        found, _ = key_set.find("a")
        (listed,) = key_set
        for given in (key, found, listed):
            given.kid, given.alg = "b", other
            given.allow_weak = True
        found, found_algorithm = key_set.find("a")
        assert (found.kid, found.alg, found_algorithm) == ("a", algorithm, algorithm)
        assert not found.allow_weak

    def test_secrets_are_not_published(self):
        key_set = KeySet([named(OctKey.generate(32), "a", "HS256")])
        with pytest.raises(InvalidKeyError, match="no public part"):
            key_set.to_jwks()

    def test_key_that_cannot_verify(self):
        public = RSAKey.import_public_key(RSA.public_key)
        secret = OctKey.generate(32)
        for key, alg in ((public, "RS256"), (secret, "HS256")):
            key.alg, key.key_ops = alg, ["sign"]
            with pytest.raises(InvalidKeyError, match="cannot verify"):
                KeySet([key])

    def test_weak_key_kept_on_purpose(self, rsa_1024_weak_key):
        with pytest.warns(KeyLengthSecurityWarning):
            weak = RSAKey.import_key(rsa_1024_weak_key["private_pem"], allow_weak=True)
        weak.alg = "RS256"
        token = encode(CLAIMS, weak, Alg.RS256)
        assert decode_with_key_set(token, KeySet([weak])).sub == "me"

    def test_repr_has_no_secret(self):
        secret = OctKey.generate(32)
        key_set = KeySet([named(secret, "a", "HS256")])
        assert repr(key_set) == "KeySet({'a': 'HS256'})"

    def test_published_set_can_be_read_by_others(self):
        keys = [named(ECKey.generate("P-256"), "a"), named(RSA, "b", "RS256")]
        document = json.dumps(KeySet(keys).to_jwks())
        key_set = KeySet.from_jwks(document, [Alg.ES256, "RS256"])
        assert key_set.skipped == ()
        for key, alg in zip(keys, (Alg.ES256, Alg.RS256), strict=True):
            assert decode_with_key_set(encode(CLAIMS, key, alg), key_set).sub == "me"


class TestWhatTheTokenCanDo:
    KEYS = KeySet([named(RSA, "a", "RS256"), named(OTHER_RSA, "b", "RS256")])

    def test_wrong_name(self):
        token = forge(CLAIMS, {"alg": "RS256", "kid": "b"}, RSA, Alg.RS256)
        with pytest.raises(SignatureVerificationError):
            decode_with_key_set(token, self.KEYS)

    @pytest.mark.parametrize("kid", ["c", "", "A", "a ", "a\0", "../a", "é", "x" * 500])
    def test_unknown_name(self, kid):
        token = forge(CLAIMS, {"alg": "RS256", "kid": kid}, RSA, Alg.RS256)
        with pytest.raises(UnknownKeyError) as caught:
            decode_with_key_set(token, self.KEYS)
        assert caught.value.kid == kid
        assert len(str(caught.value)) < 200
        assert isinstance(caught.value, InvalidTokenError)

    def test_name_is_escaped_in_the_error(self):
        token = forge(
            CLAIMS, {"alg": "RS256", "kid": "a\nroot logged in"}, RSA, Alg.RS256
        )
        with pytest.raises(UnknownKeyError) as caught:
            decode_with_key_set(token, self.KEYS)
        assert "\n" not in str(caught.value)

    def test_no_name(self):
        """The keys are never tried one after the other."""
        token = forge(CLAIMS, {"alg": "RS256"}, RSA, Alg.RS256)
        with pytest.raises(UnknownKeyError, match="does not name its key") as caught:
            decode_with_key_set(token, self.KEYS)
        assert caught.value.kid is None

    @pytest.mark.parametrize("kid", [None, 1, True, ["a"], {"a": 1}])
    def test_name_that_is_not_a_text(self, kid):
        token = forge(CLAIMS, {"alg": "RS256", "kid": kid}, RSA, Alg.RS256)
        for key_set in (self.KEYS, KeySet([named(RSA, None, "RS256")])):
            with pytest.raises(InvalidHeadersError):
                decode_with_key_set(token, key_set)

    def test_two_names(self):
        headers = b'{"alg":"RS256","kid":"b","kid":"a"}'
        signing_input = urlsafe_b64encode(headers) + b"." + urlsafe_b64encode(b"{}")
        signature = Alg.RS256.get_instance().sign(signing_input, RSA)
        with pytest.raises(InvalidHeadersError):
            decode_with_key_set(
                signing_input + b"." + urlsafe_b64encode(signature), self.KEYS
            )

    @pytest.mark.parametrize(
        "algorithm", ["PS256", "RS512", "HS256", "none", "", None, 1]
    )
    def test_algorithm_is_the_one_of_the_key(self, algorithm):
        """RFC 8725, section 3.1. A PS256 signature by the right key is refused too."""
        real = Alg.PS256 if algorithm == "PS256" else Alg.RS256
        token = forge(CLAIMS, {"alg": algorithm, "kid": "a"}, RSA, real)
        with pytest.raises((AlgorithmMismatchError, HeadersValidationError)):
            decode_with_key_set(token, self.KEYS)
        with pytest.raises(AlgorithmMismatchError):
            decode_with_key_set(token, self.KEYS, headers_validation=Validation.DISABLE)

    def test_public_key_as_hmac_secret(self):
        """The classic attack: a token signed with HMAC, the public key being the secret."""
        for kid in ("a", "b"):
            parts = (b'{"alg":"HS256","kid":"%s"}' % kid.encode(), b'{"sub":"admin"}')
            signing_input = b".".join(urlsafe_b64encode(part) for part in parts)
            for secret in (RSA.public_key, OTHER_RSA.public_key):
                signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
                token = signing_input + b"." + urlsafe_b64encode(signature)
                with pytest.raises(AlgorithmMismatchError):
                    decode_with_key_set(token, self.KEYS)

    def test_key_written_in_the_token_is_not_used(self):
        attacker = RSAKey.generate(2048)
        for headers in (
            {"jwk": published(attacker, kid="a")},
            {"jku": "https://attacker.example/keys"},
            {"x5u": "https://attacker.example/cert"},
            {"x5c": ["MII"]},
        ):
            token = forge(
                CLAIMS, {"alg": "RS256", "kid": "a", **headers}, attacker, Alg.RS256
            )
            with pytest.raises(SignatureVerificationError):
                decode_with_key_set(token, self.KEYS)
            with pytest.raises(UnknownKeyError):
                token = forge(
                    CLAIMS, {"alg": "RS256", "kid": "z", **headers}, attacker, Alg.RS256
                )
                decode_with_key_set(token, self.KEYS)

    @pytest.mark.parametrize("token", ["", ".", "..", "a.b", "a.b.c", "é.b.c", b"\xff.."])
    def test_malformed_tokens(self, token):
        with pytest.raises(InvalidTokenError):
            decode_with_key_set(token, self.KEYS)

    def test_size_is_checked_first(self):
        with pytest.raises(SizeExceededError):
            decode_with_key_set("a" * 20_000, self.KEYS)

    def test_options_are_the_ones_of_decode(self):
        class Headers(JOSEHeader):
            typ: str

        class Claims(JWTClaims):
            role: str

        key = named(RSA, "a", "RS256")
        token = encode(
            {"exp": 1000, "role": "admin"}, key, "RS256", validation=Validation.DISABLE
        )
        with pytest.raises(ClaimsValidationError):
            decode_with_key_set(token, self.KEYS)
        before = datetime.fromtimestamp(900, UTC)
        claims = decode_with_key_set(
            token, self.KEYS, validation=ValidationConfig(model=Claims, now=before)
        )
        assert isinstance(claims, Claims)
        assert claims.role == "admin"
        no_type = forge(CLAIMS, {"alg": "RS256", "kid": "a"}, RSA, Alg.RS256)
        with pytest.raises(HeadersValidationError):
            decode_with_key_set(no_type, self.KEYS, headers_validation=Headers)
        detached = encode(CLAIMS, key, "RS256", detach_payload=True)
        payload = b'{"sub":"me"}'
        claims = decode_with_key_set(detached, self.KEYS, with_detached_payload=payload)
        assert claims.sub == "me"


class TestPublishedKeys:
    RS256 = published(RSA, kid="a", alg="RS256")
    OTHER = published(OTHER_RSA, kid="b", alg="RS256")
    EC = published(ECKey.generate("P-256"), kid="c")

    def skipped(self, *jwks: Any, algorithms: Any = (Alg.RS256,)) -> str:
        """Read a set with one more key, which must be the only one left out."""
        key_set = KeySet.from_jwks({"keys": [*jwks, self.OTHER]}, algorithms)
        assert [key.kid for key in key_set] == ["b"]
        assert key_set.skipped
        return key_set.skipped[-1].reason

    def test_usual_set(self):
        for document in (
            {"keys": [self.RS256, self.OTHER], "other": 1},
            json.dumps({"keys": [self.RS256, self.OTHER]}),
            json.dumps({"keys": [self.RS256, self.OTHER]}).encode(),
        ):
            key_set = KeySet.from_jwks(document, [Alg.RS256])
            assert len(key_set) == 2
            assert key_set.skipped == ()
            token = encode(CLAIMS, named(RSA, "a"), Alg.RS256)
            assert decode_with_key_set(token, key_set).sub == "me"

    def test_keys_without_algorithm(self):
        """As Microsoft publishes them."""
        jwk = published(RSA, kid="a")
        assert "alg" not in jwk
        key_set = KeySet.from_jwks({"keys": [jwk]}, ["RS256"])
        assert decode_with_key_set(encode(CLAIMS, named(RSA, "a"), "RS256"), key_set)
        with pytest.raises(AlgorithmMismatchError):
            decode_with_key_set(encode(CLAIMS, named(RSA, "a"), "PS256"), key_set)
        # the algorithm of an elliptic curve is known
        both = KeySet.from_jwks({"keys": [jwk, self.EC]}, ["RS256", "ES256"])
        assert len(both) == 2
        reason = self.skipped(jwk, algorithms=["RS256", "PS256"])
        assert "several allowed algorithms" in reason

    @pytest.mark.parametrize(
        ("jwk", "reason"),
        [
            ("text", "not a JSON object"),
            (None, "not a JSON object"),
            ({}, "'kty'"),
            ({"kty": "LMS", "alg": "LMS", "pub": "AAAA"}, "'kty'"),
            ({"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA"}, "'pub'"),
            (published(AKPKey.generate(), kid="a"), "not for one of the allowed"),
            (published(RSA, kid="a", alg="PS256"), "not for one of the allowed"),
            (published(RSA, kid="a", alg="RSA-OAEP"), "cannot be used"),
            (published(RSA, kid="a", use="enc"), "'use'"),
            (published(RSA, kid="a", key_ops=["sign"]), "'key_ops'"),
            (published(RSA, kid="a", key_ops=["encrypt"]), "'key_ops'"),
            (published(RSA, kid=1), "'kid'"),
            (published(RSA, kid=None), "null"),
            (published(RSA, n="AQAB"), "not a correct RSA key"),
            (published(RSA, e="AQ"), "not a correct RSA key"),
            (published(RSA, e="AQAAAAAB"), "too large"),
            (published(ECKey.generate("P-256"), kid="a"), "not for one of the allowed"),
            (published(ECKey.generate("P-256"), kid="a", x="A" * 43), "not a correct EC"),
            (published(RSA), "no 'kid'"),
        ],
    )
    def test_key_that_cannot_be_used_is_left_out(self, jwk, reason):
        assert reason in self.skipped(jwk)

    def test_key_with_its_private_part_is_left_out(self):
        """Its owner made it public: anyone can sign with it."""
        jwk = {**export_jwk(RSA, private=True), "kid": "a"}
        assert "private" in self.skipped(jwk)
        assert "private" in self.skipped({**self.RS256, "p": jwk["p"]})
        jwk = {**export_jwk(AKPKey.generate(), private=True), "kid": "a"}
        assert "private" in self.skipped(jwk, algorithms=["RS256", "ML-DSA-65"])
        secret = {**export_jwk(OctKey.generate(32), private=True), "kid": "a"}
        assert "secret" in self.skipped(secret)

    def test_small_and_large_rsa_keys(self, rsa_1024_weak_key):
        with pytest.warns(KeyLengthSecurityWarning):
            small = RSAKey.import_key(rsa_1024_weak_key["private_pem"], allow_weak=True)
        assert "1024 bits" in self.skipped(published(small, kid="a"))
        n = urlsafe_b64encode(b"\xff" * 1025).decode()
        assert "too large" in self.skipped({**self.RS256, "n": n})

    def test_repeated_names(self):
        """Which of the keys is the right one is unknown, so none is used."""
        other = {**self.OTHER, "kid": "a"}
        assert "Several keys" in self.skipped(self.RS256, other)
        assert "Several keys" in self.skipped(self.RS256, self.RS256)
        # also if one of them could not be used anyway
        assert "Several keys" in self.skipped({**self.EC, "kid": "a"}, self.RS256)
        assert "Several keys" in self.skipped({"kid": "a"}, self.RS256)

    def test_what_is_skipped_is_listed(self):
        key_set = KeySet.from_jwks({"keys": [self.EC, self.RS256, 5]}, ["RS256"])
        assert key_set.skipped == (
            SkippedKey("c", "Key is not for one of the allowed algorithms"),
            SkippedKey(None, "Key is not a JSON object"),
        )

    def test_single_key_without_a_name(self):
        key_set = KeySet.from_jwks({"keys": [published(RSA), self.EC]}, ["RS256"])
        assert decode_with_key_set(encode(CLAIMS, RSA, "RS256"), key_set).sub == "me"

    @pytest.mark.parametrize(
        "document",
        [
            None, [], 5, "", "[]", "{", b"\xff", {}, {"keys": None}, {"keys": {}},
            {"keys": "abc"}, '{"keys":[],"keys":[]}', {"keys": []}, {"keys": [EC]},
            {"keys": [EC, {}]}, {"keys": [{}] * (MAX_PUBLISHED_KEYS + 1)},
        ],
        ids=lambda document: repr(document)[:30],
    )  # fmt: skip
    def test_set_that_cannot_be_used(self, document):
        with pytest.raises(InvalidKeyError):
            KeySet.from_jwks(document, ["RS256"])

    def test_error_gives_the_reasons(self):
        with pytest.raises(InvalidKeyError, match=r"allowed algorithms; .*'kty'"):
            KeySet.from_jwks({"keys": [self.EC, {}, self.EC | {"kid": "d"}]}, ["RS256"])

    def test_largest_set(self):
        jwks = [{**self.EC, "kid": str(i)} for i in range(MAX_PUBLISHED_KEYS)]
        assert len(KeySet.from_jwks({"keys": jwks}, ["ES256"])) == MAX_PUBLISHED_KEYS

    @pytest.mark.parametrize(
        "algorithms",
        [[], ["HS256"], ["RS256", Alg.HS512], ["none"], ["EdDSA"], ["RS256", "x"]],
    )
    def test_wrong_allowed_algorithms(self, algorithms):
        with pytest.raises(InvalidAlgorithmError):
            KeySet.from_jwks({"keys": [self.RS256]}, algorithms)

    @pytest.mark.parametrize("algorithms", ["RS256", Alg.RS256])
    def test_allowed_algorithms_must_be_a_list(self, algorithms):
        with pytest.raises(TypeError):
            KeySet.from_jwks({"keys": [self.RS256]}, algorithms)

    def test_given_document_is_not_changed(self):
        document = {"keys": [published(RSA, kid="a"), self.EC]}
        before = json.dumps(document)
        KeySet.from_jwks(document, ["RS256"])
        assert json.dumps(document) == before


class TestNameWrittenByEncode:
    KEY = named(ECKey.generate("P-256"), "a")

    def headers(self, headers: Any, **options: Any) -> dict[str, Any]:
        token = encode(CLAIMS, self.KEY, Alg.ES256, headers=headers, **options)
        assert decode(token, self.KEY, Alg.ES256).sub == "me"
        return inspect(token).headers

    def test_headers(self):
        assert self.headers(None) == {"alg": "ES256", "typ": "JWT", "kid": "a"}
        given = {"alg": "ES256", "typ": "at+jwt"}
        assert self.headers(given) == {"alg": "ES256", "typ": "at+jwt", "kid": "a"}
        assert given == {"alg": "ES256", "typ": "at+jwt"}
        model = JOSEHeader(alg="ES256", typ="at+jwt")
        assert self.headers(model) == {"alg": "ES256", "typ": "at+jwt", "kid": "a"}
        assert model.kid is None
        assert self.headers(given, headers_validation=Validation.DISABLE)["kid"] == "a"

    def test_name_given_in_the_headers_is_kept(self):
        assert self.headers({"alg": "ES256", "kid": "b"})["kid"] == "b"
        assert self.headers(JOSEHeader(alg="ES256", kid="b"))["kid"] == "b"

    def test_key_without_a_name(self):
        key = ECKey.generate("P-256")
        token = encode(CLAIMS, key, Alg.ES256)
        assert inspect(token).headers == {"alg": "ES256", "typ": "JWT"}
