"""The signing algorithms (RFC 7518, RFC 8812, RFC 9864, RFC 9964), and Alg to choose one of
them."""

from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, ClassVar, Generic, Literal, TypeVar, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from superjwt.exceptions import (
    AlgorithmNotSupportedError,
    InvalidAlgorithmError,
    InvalidKeyError,
)
from superjwt.keys import EDDSA_MESSAGE, AKPKey, ECKey, Key, OctKey, OKPKey, RSAKey
from superjwt.utils import urlsafe_b64encode


KeyType = TypeVar("KeyType", bound=Key)


class BaseJWSAlgorithm(ABC, Generic[KeyType]):
    """Base class of the algorithms: how to sign, how to verify, and with which keys."""

    name: ClassVar[str]
    description: ClassVar[str]
    default_encoded_headers: ClassVar[bytes]
    default_encoded_headers_without_typ: ClassVar[bytes]
    key_type: type[KeyType]

    def __init_subclass__(cls) -> None:
        """Encode once and for all the headers that most tokens have."""
        super().__init_subclass__()
        if "name" in vars(cls):
            headers = f'{{"alg":"{cls.name}","typ":"JWT"}}'
            cls.default_encoded_headers = urlsafe_b64encode(headers.encode())
            headers = f'{{"alg":"{cls.name}"}}'
            cls.default_encoded_headers_without_typ = urlsafe_b64encode(headers.encode())

    @abstractmethod
    def generate_key(self, *args: Any, **kwargs: Any) -> KeyType: ...

    def check_key(self, key: KeyType) -> None:
        """Refuse a key that does not fit this algorithm."""
        if not isinstance(key, self.key_type):
            raise InvalidKeyError(
                f"Key must be an {self.key_type.__name__} for algorithm {self.name}"
            )
        if self.name not in key._get_fitting_algorithms():
            raise InvalidKeyError(self._explain_misfit(key))

    def _explain_misfit(self, key: KeyType) -> str:
        """Say why a key of the right type does not fit."""
        return f"Key cannot be used with {self.name}"  # pragma: no cover

    def check_key_use(self, key: KeyType, operation: Literal["sign", "verify"]) -> None:
        """Refuse a key that does not fit, or that its owner keeps for another use."""
        self.check_key(key)
        if key.alg is not None and key.alg != self.name:
            raise InvalidKeyError(
                f"Key can only be used with '{key.alg}', not with '{self.name}'"
            )
        if key.key_ops is not None and operation not in key.key_ops:
            raise InvalidKeyError(f"Key cannot be used to {operation}: see its 'key_ops'")

    @abstractmethod
    def sign(self, data: bytes, key: KeyType) -> bytes: ...

    @abstractmethod
    def verify(self, data: bytes, signature: bytes, key: KeyType) -> bool: ...


class HMACAlgorithm(BaseJWSAlgorithm[OctKey]):
    """Base class of the HMAC algorithms."""

    key_type = OctKey

    def __init__(self, hash_algorithm: hashes.HashAlgorithm):
        self.hash_algorithm = hash_algorithm

    def generate_key(self, key_size: int | None = None) -> OctKey:
        """Generate a random symmetric key for HMAC.

        Args:
            key_size: The size of the key in bytes. If None, uses the hash output size.
                      For HS256: defaults to 32 bytes (256 bits)
                      For HS384: defaults to 48 bytes (384 bits)
                      For HS512: defaults to 64 bytes (512 bits)

        Returns:
            A new OctKey instance with a randomly generated key.
        """
        final_key_size = (
            key_size if key_size is not None else self.hash_algorithm.digest_size
        )
        return self.key_type.generate(final_key_size)

    def _explain_misfit(self, key: OctKey) -> str:
        return (
            f"HMAC key size is {len(key.private_key) * 8} bits. Key size must be >= "
            f"{self.hash_algorithm.digest_size * 8} bits for {self.name}. If it cannot be "
            "replaced yet, import it with OctKey.import_key(key, allow_weak=True)"
        )

    def sign(self, data: bytes, key: OctKey) -> bytes:
        self.check_key_use(key, "sign")

        h = hmac.HMAC(key.private_key, self.hash_algorithm)
        h.update(data)
        return h.finalize()

    def verify(self, data: bytes, signature: bytes, key: OctKey) -> bool:
        self.check_key_use(key, "verify")

        h = hmac.HMAC(key.private_key, self.hash_algorithm)
        h.update(data)
        try:
            h.verify(signature)
            return True
        except InvalidSignature:
            return False


class RSAAlgorithm(BaseJWSAlgorithm[RSAKey]):
    """Base class of the RSA algorithms."""

    key_type = RSAKey

    def __init__(
        self, hash_algorithm: hashes.HashAlgorithm, padding: padding.AsymmetricPadding
    ):
        self.hash_algorithm = hash_algorithm
        self.padding = padding

    def generate_key(self, key_size: Literal[2048, 3072, 4096] = 3072) -> RSAKey:
        """Generate a new RSA key pair.

        Args:
            key_size: The size of the key in bits. Only use 2048 for a system that cannot
                      use a larger key.
        """

        return self.key_type.generate(key_size)

    def sign(self, data: bytes, key: RSAKey) -> bytes:
        self.check_key_use(key, "sign")

        private_key = key._get_private_key_obj()
        try:
            return private_key.sign(data, self.padding, self.hash_algorithm)
        except ValueError as e:
            raise InvalidKeyError(f"RSA key is too small for {self.name}") from e

    def verify(self, data: bytes, signature: bytes, key: RSAKey) -> bool:
        self.check_key_use(key, "verify")

        public_key = key._get_public_key_obj()
        try:
            public_key.verify(signature, data, self.padding, self.hash_algorithm)
            return True
        except InvalidSignature:
            return False
        except ValueError as e:
            raise InvalidKeyError(f"RSA key is too small for {self.name}") from e


class RSAPKCS1v15Algorithm(RSAAlgorithm):
    """Base class of the RSA algorithms with a PKCS1 v1.5 padding (RSASSA-PKCS1-v1_5)."""

    def __init__(self, hash_algorithm: hashes.HashAlgorithm):
        super().__init__(hash_algorithm, padding.PKCS1v15())


class RSAPSSAlgorithm(RSAAlgorithm):
    """Base class of the RSA algorithms with a PSS padding and MGF1 (RSASSA-PSS)."""

    def __init__(self, hash_algorithm: hashes.HashAlgorithm):
        super().__init__(
            hash_algorithm,
            padding.PSS(
                mgf=padding.MGF1(hash_algorithm),
                salt_length=hash_algorithm.digest_size,
            ),
        )


class ECDSAAlgorithm(BaseJWSAlgorithm[ECKey]):
    """Base class of the ECDSA algorithms (Elliptic Curve Digital Signature Algorithm)."""

    key_type = ECKey

    def __init__(
        self, hash_algorithm: hashes.HashAlgorithm, curve: type[ec.EllipticCurve]
    ):
        self.hash_algorithm = hash_algorithm
        self.curve = curve

    def generate_key(self) -> ECKey:
        """Generate a new EC key pair for this algorithm's curve."""
        return self.key_type.generate(self.curve())

    def _explain_misfit(self, key: ECKey) -> str:
        return f"Key with the curve {key.curve_name} cannot be used with {self.name}"

    def sign(self, data: bytes, key: ECKey) -> bytes:
        self.check_key_use(key, "sign")

        # Encode r and s as raw bytes for JWT format
        private_key = key._get_private_key_obj()
        der_signature = private_key.sign(data, ec.ECDSA(self.hash_algorithm))
        r, s = decode_dss_signature(der_signature)
        length = (key.curve_key_size + 7) // 8
        return r.to_bytes(length, "big") + s.to_bytes(length, "big")

    def verify(self, data: bytes, signature: bytes, key: ECKey) -> bool:
        self.check_key_use(key, "verify")

        # Verify signature has correct length
        length = (key.curve_key_size + 7) // 8
        if len(signature) != 2 * length:
            return False

        # Decode r and s from raw bytes
        r = int.from_bytes(signature[:length], "big")
        s = int.from_bytes(signature[length:], "big")

        # Encode as DER signature
        der_signature = encode_dss_signature(r, s)

        public_key = key._get_public_key_obj()
        try:
            public_key.verify(der_signature, data, ec.ECDSA(self.hash_algorithm))
            return True
        except InvalidSignature:
            return False


class EdDSAAlgorithm(BaseJWSAlgorithm[OKPKey]):
    """Base class of the EdDSA algorithms (Edwards-curve Digital Signature Algorithm)."""

    key_type = OKPKey

    def generate_key(self) -> OKPKey:
        """Generate a new OKP key pair for this algorithm's curve."""
        return self.key_type.generate(cast("Literal['Ed25519', 'Ed448']", self.name))

    def _explain_misfit(self, key: OKPKey) -> str:
        return f"Key with the curve {key.curve_name} cannot be used with {self.name}"

    def sign(self, data: bytes, key: OKPKey) -> bytes:
        self.check_key_use(key, "sign")

        private_key = key._get_private_key_obj()
        return private_key.sign(data)

    def verify(self, data: bytes, signature: bytes, key: OKPKey) -> bool:
        self.check_key_use(key, "verify")

        public_key = key._get_public_key_obj()
        try:
            public_key.verify(signature, data)
            return True
        except InvalidSignature:
            return False


class MLDSAAlgorithm(BaseJWSAlgorithm[AKPKey]):
    """Base class of the ML-DSA algorithms (Module-Lattice-Based Digital Signature Algorithm).

    RFC 9964 asks for an empty context, which is the default one of cryptography.
    """

    key_type = AKPKey

    def generate_key(self) -> AKPKey:
        """Generate a new AKP key pair for this algorithm."""
        return self.key_type.generate(
            cast("Literal['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']", self.name)
        )

    def _explain_misfit(self, key: AKPKey) -> str:
        return f"Key for {key.usable_algorithms[0]} cannot be used with {self.name}"

    def sign(self, data: bytes, key: AKPKey) -> bytes:
        self.check_key_use(key, "sign")

        private_key = key._get_private_key_obj()
        return private_key.sign(data)

    def verify(self, data: bytes, signature: bytes, key: AKPKey) -> bool:
        self.check_key_use(key, "verify")

        public_key = key._get_public_key_obj()
        try:
            public_key.verify(signature, data)
            return True
        except InvalidSignature:
            return False


class HS256Algorithm(HMACAlgorithm):
    name = "HS256"
    description = "HMAC with SHA-256 signature"

    def __init__(self) -> None:
        super().__init__(hashes.SHA256())


class HS384Algorithm(HMACAlgorithm):
    name = "HS384"
    description = "HMAC with SHA-384 signature"

    def __init__(self) -> None:
        super().__init__(hashes.SHA384())


class HS512Algorithm(HMACAlgorithm):
    name = "HS512"
    description = "HMAC with SHA-512 signature"

    def __init__(self) -> None:
        super().__init__(hashes.SHA512())


class RS256Algorithm(RSAPKCS1v15Algorithm):
    name = "RS256"
    description = "RSASSA-PKCS1-v1_5 using SHA-256"

    def __init__(self) -> None:
        super().__init__(hashes.SHA256())


class RS384Algorithm(RSAPKCS1v15Algorithm):
    name = "RS384"
    description = "RSASSA-PKCS1-v1_5 using SHA-384"

    def __init__(self) -> None:
        super().__init__(hashes.SHA384())


class RS512Algorithm(RSAPKCS1v15Algorithm):
    name = "RS512"
    description = "RSASSA-PKCS1-v1_5 using SHA-512"

    def __init__(self) -> None:
        super().__init__(hashes.SHA512())


class PS256Algorithm(RSAPSSAlgorithm):
    name = "PS256"
    description = "RSASSA-PSS using SHA-256 and MGF1 with SHA-256"

    def __init__(self) -> None:
        super().__init__(hashes.SHA256())


class PS384Algorithm(RSAPSSAlgorithm):
    name = "PS384"
    description = "RSASSA-PSS using SHA-384 and MGF1 with SHA-384"

    def __init__(self) -> None:
        super().__init__(hashes.SHA384())


class PS512Algorithm(RSAPSSAlgorithm):
    name = "PS512"
    description = "RSASSA-PSS using SHA-512 and MGF1 with SHA-512"

    def __init__(self) -> None:
        super().__init__(hashes.SHA512())


class ES256Algorithm(ECDSAAlgorithm):
    name = "ES256"
    description = "ECDSA using secp256r1 (NIST P-256) curve and SHA-256"

    def __init__(self) -> None:
        super().__init__(hashes.SHA256(), ec.SECP256R1)


class ES256KAlgorithm(ECDSAAlgorithm):
    name = "ES256K"
    description = "ECDSA using secp256k1 curve and SHA-256"

    def __init__(self) -> None:
        super().__init__(hashes.SHA256(), ec.SECP256K1)


class ES384Algorithm(ECDSAAlgorithm):
    name = "ES384"
    description = "ECDSA using secp384r1 (NIST P-384) curve and SHA-384"

    def __init__(self) -> None:
        super().__init__(hashes.SHA384(), ec.SECP384R1)


class ES512Algorithm(ECDSAAlgorithm):
    name = "ES512"
    description = "ECDSA using secp521r1 (NIST P-521) curve and SHA-512"

    def __init__(self) -> None:
        super().__init__(hashes.SHA512(), ec.SECP521R1)


class Ed25519Algorithm(EdDSAAlgorithm):
    name = "Ed25519"
    description = "EdDSA signature algorithm using Ed25519 curve"


class Ed448Algorithm(EdDSAAlgorithm):
    name = "Ed448"
    description = "EdDSA signature algorithm using Ed448 curve"


class MLDSA44Algorithm(MLDSAAlgorithm):
    name = "ML-DSA-44"
    description = "ML-DSA signature algorithm of security category 2"


class MLDSA65Algorithm(MLDSAAlgorithm):
    name = "ML-DSA-65"
    description = "ML-DSA signature algorithm of security category 3"


class MLDSA87Algorithm(MLDSAAlgorithm):
    name = "ML-DSA-87"
    description = "ML-DSA signature algorithm of security category 5"


ALGORITHMS: dict[str, BaseJWSAlgorithm[Any]] = {
    algorithm.name: algorithm
    for algorithm in (
        HS256Algorithm(),
        HS384Algorithm(),
        HS512Algorithm(),
        RS256Algorithm(),
        RS384Algorithm(),
        RS512Algorithm(),
        PS256Algorithm(),
        PS384Algorithm(),
        PS512Algorithm(),
        ES256Algorithm(),
        ES256KAlgorithm(),
        ES384Algorithm(),
        ES512Algorithm(),
        Ed25519Algorithm(),
        Ed448Algorithm(),
        MLDSA44Algorithm(),
        MLDSA65Algorithm(),
        MLDSA87Algorithm(),
    )
}

# to know the algorithm of most tokens without decoding their headers
ALGORITHM_NAME_BY_ENCODED_HEADERS: dict[bytes, str] = {
    encoded_headers: name
    for name, algorithm in ALGORITHMS.items()
    for encoded_headers in (
        algorithm.default_encoded_headers,
        algorithm.default_encoded_headers_without_typ,
    )
}


class Alg(str, Enum):
    """The name of a signing algorithm, as in the 'alg' header."""

    HS256 = "HS256"
    HS384 = "HS384"
    HS512 = "HS512"
    RS256 = "RS256"
    RS384 = "RS384"
    RS512 = "RS512"
    PS256 = "PS256"
    PS384 = "PS384"
    PS512 = "PS512"
    ES256 = "ES256"
    ES256K = "ES256K"
    ES384 = "ES384"
    ES512 = "ES512"
    EdDSA = "EdDSA"  # not supported: only here for a clear error
    Ed25519 = "Ed25519"
    Ed448 = "Ed448"
    ML_DSA_44 = "ML-DSA-44"
    ML_DSA_65 = "ML-DSA-65"
    ML_DSA_87 = "ML-DSA-87"

    def get_instance(self) -> BaseJWSAlgorithm[Any]:
        """Get the algorithm that has this name."""
        return self.get_algorithm(self)

    @staticmethod
    def get_algorithm(name: "Alg | str") -> BaseJWSAlgorithm[Any]:
        """Get an algorithm from its name."""
        if name in ALGORITHMS:
            return ALGORITHMS[name]
        if name == "EdDSA":
            raise AlgorithmNotSupportedError(EDDSA_MESSAGE)
        # a long text can be a secret, given in the place of the algorithm
        is_name = isinstance(name, str) and len(name) <= 16
        raise InvalidAlgorithmError(
            (f"Algorithm '{name}'" if is_name else "Value given as algorithm")
            + " is not a valid JWS algorithm"
        )


ALGORITHM_NAMES = frozenset(alg.value for alg in Alg)
