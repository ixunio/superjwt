import json

import pytest

from superjwt import (
    Alg,
    ECKey,
    JOSEHeader,
    JWSToken,
    KeySet,
    OctKey,
    OKPKey,
    RSAKey,
    Validation,
    decode,
    decode_with_key_set,
    encode,
    inspect,
    set_max_token_bytes,
)
from superjwt.exceptions import (
    AlgorithmMismatchError,
    HeadersValidationError,
    InvalidHeadersError,
    InvalidPayloadError,
    InvalidTokenError,
    SignatureVerificationError,
    SizeExceededError,
)
from superjwt.jws import (
    check_algorithm_match,
    check_compact_size,
    check_headers,
    decode_headers,
    decode_payload,
    decode_signature,
    get_max_token_bytes,
    jws_decode,
    jws_encode,
    split_compact,
)
from superjwt.utils import urlsafe_b64encode

from .conftest import JWTCustomClaims


# ============================================================================
# JWS Encode Tests
# ============================================================================


class TestJWSEncode:
    def test_encode_basic(self, claims_fixed_dt: JWTCustomClaims, secret_key: str):
        """Test basic JWS encoding."""
        key = OctKey.import_key(secret_key)
        compact = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            key,
            Alg.HS256.get_instance(),
        )
        assert isinstance(compact, bytes)
        assert compact.count(b".") == 2

    def test_encode_with_custom_headers(
        self, claims_fixed_dt: JWTCustomClaims, secret_key: str
    ):
        """Test encoding with custom headers."""
        key = OctKey.import_key(secret_key)
        headers = {"alg": "HS256", "typ": "JWT", "kid": "key-123"}

        compact = jws_encode(
            headers,
            claims_fixed_dt.to_json(),
            key,
            Alg.HS256.get_instance(),
        )

        token = inspect(compact)
        assert token.headers["kid"] == "key-123"
        assert token.headers["alg"] == "HS256"

    def test_encode_with_pydantic_headers(
        self, claims_fixed_dt: JWTCustomClaims, secret_key: str
    ):
        """Test encoding with Pydantic headers."""
        key = OctKey.import_key(secret_key)
        headers = JOSEHeader(alg="HS256", kid="test-key")

        compact = jws_encode(
            headers,
            claims_fixed_dt.to_json(),
            key,
            Alg.HS256.get_instance(),
        )

        token = inspect(compact)
        assert token.headers["kid"] == "test-key"

    def test_encode_detached_payload(
        self, claims_fixed_dt: JWTCustomClaims, secret_key: str
    ):
        """Test encoding with detached payload."""
        key = OctKey.import_key(secret_key)
        compact = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            key,
            Alg.HS256.get_instance(),
            detach_payload=True,
        )

        parts = compact.split(b".")
        assert len(parts) == 3
        assert parts[1] == b""  # Empty payload section

    def test_encode_wrong_header_algorithm(
        self, claims_fixed_dt: JWTCustomClaims, secret_key: str
    ):
        """Test that wrong algorithm in headers raises validation error."""
        key = OctKey.import_key(secret_key)
        headers = JOSEHeader(alg="HS256")
        headers.alg = "ABCDEF"  # wrong algorithm in header  # type: ignore

        with pytest.raises(HeadersValidationError):
            jws_encode(
                headers,
                claims_fixed_dt.to_json(),
                key,
                Alg.HS256.get_instance(),
            )

        # Even with validation disabled, we enforce consistency
        with pytest.raises(AlgorithmMismatchError):
            jws_encode(
                headers,
                claims_fixed_dt.to_json(),
                key,
                Alg.HS256.get_instance(),
                headers_validation=Validation.DISABLE,
            )

    def test_encode_algorithm_mismatch(
        self, claims_fixed_dt: JWTCustomClaims, secret_key: str
    ):
        """Test that encoding with mismatched algorithm in headers raises error."""
        key = OctKey.import_key(secret_key)
        headers = {"alg": "HS512", "typ": "JWT"}

        with pytest.raises(AlgorithmMismatchError) as exc:
            jws_encode(
                headers,
                claims_fixed_dt.to_json(),
                key,
                Alg.HS256.get_instance(),
            )
        assert "does not match" in str(exc.value)

    def test_encode_with_bytes_key(self, claims_fixed_dt: JWTCustomClaims):
        """Test encoding with raw bytes key."""
        compact = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            b"my-secret-key-bytes-32-long!!!!!",
            Alg.HS256.get_instance(),
        )
        assert isinstance(compact, bytes)

    def test_encode_with_str_key(self, claims_fixed_dt: JWTCustomClaims):
        """Test encoding with string key."""
        compact = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            "my-secret-key-string-32-long!!!!",
            Alg.HS256.get_instance(),
        )
        assert isinstance(compact, bytes)


# ============================================================================
# JWS Decode Tests
# ============================================================================


class TestJWSDecode:
    def test_decode_basic(self, claims_fixed_dt: JWTCustomClaims, secret_key: str):
        """Test basic JWS decoding."""
        key = OctKey.import_key(secret_key)
        compact = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            key,
            Alg.HS256.get_instance(),
        )

        payload = jws_decode(compact, key, Alg.HS256.get_instance())
        assert payload == claims_fixed_dt.to_dict()

    def test_decode_with_bytes_key(self, claims_fixed_dt: JWTCustomClaims):
        """Test decoding with raw bytes key."""
        key_bytes = b"my-secret-key-bytes-32-long!!!!!"
        compact = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            key_bytes,
            Alg.HS256.get_instance(),
        )

        payload = jws_decode(compact, key_bytes, Alg.HS256.get_instance())
        assert payload["sub"] == claims_fixed_dt.sub

    def test_decode_algorithm_mismatch(self, secret_key: str):
        """Test that decoding with mismatched algorithm in headers raises error."""
        compact = (
            "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9"
            "."
            "eyJpc3MiOiJ1c2VyLTEyMyJ9"
            "."
            "Mp0Pcwsz5VECK11Kf2ZZNF_SMKu5CgBeLN9ZOP04kZo"
        )
        assert inspect(compact).headers["alg"] == "HS512"
        with pytest.raises(AlgorithmMismatchError) as exc:
            jws_decode(compact, secret_key, Alg.HS256.get_instance())
        assert "does not match" in str(exc.value)

    def test_decode_invalid_signature(
        self, claims_fixed_dt: JWTCustomClaims, secret_key: str
    ):
        """Test decoding with invalid signature."""
        key = OctKey.import_key(secret_key)
        compact = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            key,
            Alg.HS256.get_instance(),
        )

        # Tamper with signature
        parts = compact.split(b".")
        parts[2] = urlsafe_b64encode(b"tampered-signature")
        tampered = b".".join(parts)

        with pytest.raises(SignatureVerificationError):
            jws_decode(tampered, key, Alg.HS256.get_instance())

    def test_decode_wrong_key(self, claims_fixed_dt: JWTCustomClaims, secret_key: str):
        """Test decoding with wrong key."""
        key1 = OctKey.import_key(secret_key)
        key2 = OctKey.import_key("different-key-32-bytes-long!!!!!")

        compact = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            key1,
            Alg.HS256.get_instance(),
        )

        with pytest.raises(SignatureVerificationError):
            jws_decode(compact, key2, Alg.HS256.get_instance())


# ============================================================================
# Token Format Tests
# ============================================================================


class TestTokenFormat:
    def test_split_compact(self):
        parts = (b"header", b"payload", b"signature")
        assert split_compact(b"header.payload.signature") == parts
        assert split_compact("header.payload.signature") == parts

    @pytest.mark.parametrize("compact", ["", "header", "a.b", "a.b.c.d", b"a.b.c.d.e"])
    def test_wrong_number_of_parts(self, compact):
        with pytest.raises(InvalidTokenError, match="exactly 3 parts"):
            split_compact(compact)

    @pytest.mark.parametrize("compact", [None, 1, ["a", "b", "c"], bytearray(b"a.b.c")])
    def test_token_of_another_type(self, compact):
        key = OctKey.generate()
        key.alg = "HS256"
        key_set = KeySet([key])
        for read in (
            inspect,
            lambda compact: decode(compact, "a" * 32, "HS256"),
            lambda compact: decode_with_key_set(compact, key_set),
        ):
            with pytest.raises(TypeError, match="Token must be bytes or str, not"):
                read(compact)

    def test_detached_payload(self, secret_key: str):
        algorithm = Alg.HS256.get_instance()
        payload = '{"sub":"me"}'
        compact = jws_encode(None, payload, secret_key, algorithm)
        detached = jws_encode(None, payload, secret_key, algorithm, detach_payload=True)
        headers, _, signature = split_compact(compact)
        assert split_compact(detached) == (headers, b"", signature)

        received = payload.encode()
        assert jws_decode(
            detached, secret_key, algorithm, with_detached_payload=received
        ) == {"sub": "me"}
        with pytest.raises(InvalidTokenError, match="already has a payload"):
            jws_decode(compact, secret_key, algorithm, with_detached_payload=received)
        with pytest.raises(InvalidPayloadError, match="no payload"):
            jws_decode(detached, secret_key, algorithm)

    def test_parts_of_an_inspected_token(self):
        compact = b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZSJ9.AAAA"
        token = inspect(compact)
        assert token == JWSToken(
            headers={"alg": "HS256"},
            payload={"sub": "me"},
            signature=b"\0\0\0",
            encoded_headers=b"eyJhbGciOiJIUzI1NiJ9",
            encoded_payload=b"eyJzdWIiOiJtZSJ9",
            encoded_signature=b"AAAA",
        )
        assert token.signing_input == b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZSJ9"
        assert token.compact == compact


class TestSizeCheck:
    def test_default_limit(self):
        assert get_max_token_bytes() == 16 * 1024
        for compact in (b"a" * 16 * 1024, "a" * 16 * 1024):
            check_compact_size(compact)
            with pytest.raises(SizeExceededError, match="exceeds maximum of 16384"):
                check_compact_size(compact + compact[:1])

    def test_custom_limit(self, secret_key: str):
        compact = encode({"text": "a" * 2000}, secret_key, Alg.HS256)
        default = get_max_token_bytes()
        try:
            set_max_token_bytes(1024)
            with pytest.raises(SizeExceededError, match="exceeds maximum of 1024"):
                decode(compact, secret_key, Alg.HS256)
            with pytest.raises(SizeExceededError, match="exceeds maximum of 1024"):
                encode({"text": "a" * 2000}, secret_key, Alg.HS256)
            set_max_token_bytes(len(compact))
            decode(compact, secret_key, Alg.HS256)
        finally:
            set_max_token_bytes(default)


# ============================================================================
# Decoding Individual Parts Tests
# ============================================================================


class TestDecodeParts:
    def test_decode_headers_valid(self):
        """Test decoding valid headers."""
        headers_dict = {"alg": "HS256", "typ": "JWT"}
        encoded = urlsafe_b64encode(json.dumps(headers_dict).encode())

        decoded = decode_headers(encoded)
        assert decoded == headers_dict

    def test_decode_headers_invalid_base64(self):
        """Test decoding headers with invalid base64."""
        with pytest.raises(InvalidHeadersError) as exc:
            decode_headers(b"!!!invalid-base64!!!")
        assert "not valid Base64url" in str(exc.value)

    def test_decode_headers_invalid_json(self):
        """Test decoding headers with invalid JSON."""
        encoded = urlsafe_b64encode(b"{invalid json")
        with pytest.raises(InvalidHeadersError) as exc:
            decode_headers(encoded)
        assert "not valid JSON" in str(exc.value)

    def test_decode_headers_non_dict(self):
        """Test decoding headers that are not a dict."""
        encoded = urlsafe_b64encode(json.dumps(["not", "a", "dict"]).encode())
        with pytest.raises(InvalidHeadersError) as exc:
            decode_headers(encoded)
        assert "not a JSON object" in str(exc.value)

    def test_decode_payload_valid(self):
        """Test decoding valid payload."""
        payload_dict = {"sub": "user123", "iat": 1234567890}
        encoded = urlsafe_b64encode(json.dumps(payload_dict).encode())

        decoded = decode_payload(encoded)
        assert decoded == payload_dict

    def test_decode_payload_invalid_base64(self):
        """Test decoding payload with invalid base64."""
        with pytest.raises(InvalidPayloadError) as exc:
            decode_payload(b"!!!invalid-base64!!!")
        assert "not valid Base64url" in str(exc.value)

    def test_decode_payload_non_dict(self):
        """Test decoding payload that is not a dict."""
        encoded = urlsafe_b64encode(json.dumps("not a dict").encode())
        with pytest.raises(InvalidPayloadError) as exc:
            decode_payload(encoded)
        assert "not a JSON object" in str(exc.value)

    def test_decode_signature_valid(self):
        """Test decoding valid signature."""
        signature = b"binary-signature-data"
        encoded = urlsafe_b64encode(signature)

        decoded = decode_signature(encoded)
        assert decoded == signature

    def test_decode_signature_invalid_base64(self):
        """Test decoding signature with invalid base64."""
        with pytest.raises(InvalidTokenError) as exc:
            decode_signature(b"!!!invalid-base64!!!")
        assert "not valid Base64url" in str(exc.value)

    def test_decode_parts_complete(self):
        """Test decoding all parts together."""
        headers_dict = {"alg": "HS256"}
        payload_dict = {"sub": "user123"}
        signature = b"signature"

        encoded_headers = urlsafe_b64encode(json.dumps(headers_dict).encode())
        encoded_payload = urlsafe_b64encode(json.dumps(payload_dict).encode())
        encoded_signature = urlsafe_b64encode(signature)

        headers = decode_headers(encoded_headers)
        payload = decode_payload(encoded_payload)
        sig = decode_signature(encoded_signature)

        assert headers == headers_dict
        assert payload == payload_dict
        assert sig == signature


# ============================================================================
# Validation Tests
# ============================================================================


class TestValidation:
    def test_check_headers_valid(self):
        """Test validating valid headers."""
        headers = {"alg": "HS256", "typ": "JWT"}
        check_headers(headers, JOSEHeader, Alg.HS256.get_instance())
        # Should not raise

    def test_check_headers_invalid(self):
        """Test validating invalid headers."""
        headers = {"alg": "HS256", "typ": 123}  # typ should be string
        with pytest.raises(HeadersValidationError):
            check_headers(headers, JOSEHeader, Alg.HS256.get_instance())

    def test_validate_headers_disabled(self):
        """Test that validation can be disabled."""
        headers = {"alg": "HS256", "typ": 123}
        check_headers(headers, None, Alg.HS256.get_instance())
        # Should not raise error with validation disabled

    def test_check_algorithm_match_valid(self):
        """Test algorithm match check with matching algorithms."""
        headers = JOSEHeader(alg="HS256")
        check_algorithm_match(headers.alg, Alg.HS256.get_instance())
        # Should not raise

    def test_check_algorithm_match_invalid(self):
        """Test algorithm match check with mismatched algorithms."""
        headers = JOSEHeader(alg="HS512")
        with pytest.raises(AlgorithmMismatchError) as exc:
            check_algorithm_match(headers.alg, Alg.HS256.get_instance())
        assert "does not match" in str(exc.value)

        # Should not raise


# ============================================================================
# Integration Tests with Different Algorithms
# ============================================================================


class TestAlgorithmIntegration:
    def test_encode_decode_hmac_algorithms(self, claims_fixed_dt: JWTCustomClaims):
        """Test encode/decode with all HMAC algorithms."""
        secret = "test-secret-key-which-is-64-bytes-long-as-HS512-needs-it-so-long"

        for alg in [Alg.HS256, Alg.HS384, Alg.HS512]:
            key = OctKey.import_key(secret)
            compact = jws_encode(
                None,
                claims_fixed_dt.to_json(),
                key,
                alg.get_instance(),
            )

            payload = jws_decode(compact, key, alg.get_instance())
            assert payload["sub"] == claims_fixed_dt.sub

    def test_encode_decode_rsa_algorithms(
        self, claims_fixed_dt: JWTCustomClaims, rsa_2048_key_pair
    ):
        """Test encode/decode with RSA algorithms."""
        for alg in [Alg.RS256, Alg.RS384, Alg.RS512]:
            private_key = RSAKey.import_private_key(rsa_2048_key_pair.private_pem)
            public_key = RSAKey.import_public_key(rsa_2048_key_pair.public_pem)

            compact = jws_encode(
                None,
                claims_fixed_dt.to_json(),
                private_key,
                alg.get_instance(),
            )

            payload = jws_decode(compact, public_key, alg.get_instance())
            assert payload["sub"] == claims_fixed_dt.sub

    def test_encode_decode_ec_algorithms(
        self, claims_fixed_dt: JWTCustomClaims, ec_p256_key_pair
    ):
        """Test encode/decode with EC algorithms."""
        private_key = ECKey.import_private_key(ec_p256_key_pair.private_pem)
        public_key = ECKey.import_public_key(ec_p256_key_pair.public_pem)

        compact = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            private_key,
            Alg.ES256.get_instance(),
        )

        payload = jws_decode(compact, public_key, Alg.ES256.get_instance())
        assert payload["sub"] == claims_fixed_dt.sub

    def test_encode_decode_eddsa_algorithms(
        self, claims_fixed_dt: JWTCustomClaims, ed25519_key_pair, ed448_key_pair
    ):
        """Test encode/decode with EdDSA algorithms."""
        # Test Ed25519
        private_key_ed25519 = OKPKey.import_private_key(ed25519_key_pair.private_pem)
        public_key_ed25519 = OKPKey.import_public_key(ed25519_key_pair.public_pem)

        compact_ed25519 = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            private_key_ed25519,
            Alg.Ed25519.get_instance(),
        )

        payload_ed25519 = jws_decode(
            compact_ed25519, public_key_ed25519, Alg.Ed25519.get_instance()
        )
        assert payload_ed25519["sub"] == claims_fixed_dt.sub

        # Test Ed448
        private_key_ed448 = OKPKey.import_private_key(ed448_key_pair.private_pem)
        public_key_ed448 = OKPKey.import_public_key(ed448_key_pair.public_pem)

        compact_ed448 = jws_encode(
            None,
            claims_fixed_dt.to_json(),
            private_key_ed448,
            Alg.Ed448.get_instance(),
        )

        payload_ed448 = jws_decode(
            compact_ed448, public_key_ed448, Alg.Ed448.get_instance()
        )
        assert payload_ed448["sub"] == claims_fixed_dt.sub
