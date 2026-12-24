"""The keys that sign and verify tokens: OctKey, RSAKey, ECKey, OKPKey and AKPKey."""

import inspect
import secrets
import warnings
from abc import ABC, abstractmethod
from typing import Any, ClassVar, Generic, Literal, NamedTuple, Self, TypeVar, cast

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, rsa

from superjwt.exceptions import (
    AlgorithmNotSupportedError,
    InvalidKeyError,
    KeyLengthSecurityWarning,
)
from superjwt.key_formats import describe_key, is_pem_format
from superjwt.utils import as_bytes, can_be_utf8, describe_value


EDDSA_MESSAGE = (
    "Algorithm 'EdDSA' is not supported: "
    "it was replaced by 'Ed25519' and 'Ed448' (RFC 9864)"
)


class Key(ABC):
    """Base class of the keys.

    A key can have a name (kid), and be limited to one algorithm (alg), or to signing or
    verifying (key_ops).
    """

    name: ClassVar[str]
    description: ClassVar[str]
    algorithms: ClassVar[tuple[str, ...]]

    # set by the caller, for a key that cannot be replaced yet
    allow_weak: bool = False

    _private_key: bytes = b""
    _public_key: bytes = b""
    _kid: str | None = None
    _alg: str | None = None
    _key_ops: frozenset[str] | None = None

    @property
    def private_key(self) -> bytes:
        """The secret of an HMAC algorithm, or the private key as it was given. Empty if the
        key does not have it."""
        return self._private_key

    @property
    def public_key(self) -> bytes:
        """The public key, as it was given. Empty if the key does not have it."""
        return self._public_key

    @property
    def kid(self) -> str | None:
        """The name of the key, for a token to say with which key it was signed."""
        return self._kid

    @kid.setter
    def kid(self, kid: str | None) -> None:
        if kid is not None and not isinstance(kid, str):
            raise InvalidKeyError("Key ID 'kid' must be a string")
        if kid is not None and not can_be_utf8(kid):
            raise InvalidKeyError("Key ID 'kid' cannot be encoded as UTF-8")
        self._kid = kid

    @property
    def alg(self) -> str | None:
        """The only algorithm that the key can be used with, if it was chosen."""
        return self._alg

    @alg.setter
    def alg(self, alg: str | None) -> None:
        if alg is None:
            self._alg = None
            return
        for name in self._get_fitting_algorithms():
            if name == alg:
                self._alg = name
                return
        if alg == "EdDSA" and isinstance(self, OKPKey):
            raise InvalidKeyError(EDDSA_MESSAGE)
        raise InvalidKeyError(
            f"Algorithm {describe_value(alg)} cannot be used with this key"
        )

    @property
    def key_ops(self) -> frozenset[str] | None:
        """What the key can be used for, "sign" or "verify". Both if it is None."""
        return self._key_ops

    @key_ops.setter
    def key_ops(
        self, key_ops: list[str] | tuple[str, ...] | set[str] | frozenset[str] | None
    ) -> None:
        if key_ops is None:
            self._key_ops = None
            return
        if (
            not isinstance(key_ops, (list, tuple, set, frozenset))
            or not all(isinstance(operation, str) for operation in key_ops)
            or len(set(key_ops)) != len(key_ops)
        ):
            raise InvalidKeyError(
                "'key_ops' must be a list of strings without duplicates"
            )
        if {"sign", "verify"}.isdisjoint(key_ops):
            raise InvalidKeyError(
                "Key is not for signatures: its 'key_ops' has neither 'sign' nor 'verify'"
            )
        self._key_ops = frozenset(key_ops)

    @property
    def usable_algorithms(self) -> tuple[str, ...]:
        """The names of the algorithms that the key can be used with."""
        return self._get_fitting_algorithms() if self._alg is None else (self._alg,)

    def _get_fitting_algorithms(self) -> tuple[str, ...]:
        return self.algorithms

    @classmethod
    @abstractmethod
    def import_signing_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        """Make a key from the part needed to sign a token.

        This is the secret of an HMAC algorithm, or the private key of another one.
        """

    @classmethod
    @abstractmethod
    def import_verifying_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        """Make a key from the part needed to verify a token.

        This is the secret of an HMAC algorithm, or the public key of another one.
        """

    @classmethod
    @abstractmethod
    def generate(cls, *args: Any, **kwargs: Any) -> Self:
        """Generate a new key."""

    @abstractmethod
    def _prepare_key(
        self,
        private_key: bytes | None = None,
        public_key: bytes | None = None,
        derive_public_key: bool = True,
    ) -> None:
        """Load the given parts of the key."""

    def _refuse_weak_key(self, message: str) -> None:
        if not self.allow_weak:
            raise InvalidKeyError(
                f"{message}. If it cannot be replaced yet, import it with allow_weak=True"
            )
        # about the line that imports the key, whichever function it calls
        frame, level = inspect.currentframe(), 1
        while frame is not None and frame.f_globals.get("__package__") == __package__:
            frame, level = frame.f_back, level + 1
        warnings.warn(message, KeyLengthSecurityWarning, stacklevel=level)

    @classmethod
    def import_key(
        cls,
        private_key: bytes | str | None = None,
        public_key: bytes | str | None = None,
        *,
        derive_public_key: bool = True,
        allow_weak: bool = False,
    ) -> Self:
        """Make a key from its private part, its public part, or both.

        When importing an asymmetric key, if only the private key is provided,
        the public key will be derived from it unless derive_public_key is False.
        If both private_key and public_key are provided, they must match.

        A key that is too short to be safe is refused. With allow_weak, it is accepted with a
        warning: this is for a key that cannot be replaced yet.
        """

        if not isinstance(allow_weak, bool):
            raise TypeError("allow_weak must be a bool")
        if private_key is None and public_key is None:
            raise InvalidKeyError("No key was provided")

        if private_key is not None:
            private_key = _read_key(private_key)
            if len(private_key) == 0:
                raise InvalidKeyError("Private key must not be empty")
        if public_key is not None:
            public_key = _read_key(public_key)
            if len(public_key) == 0:
                raise InvalidKeyError("Public key must not be empty")
        key = cls()
        key.allow_weak = allow_weak
        key._prepare_key(private_key, public_key, derive_public_key)
        return key


def _read_key(key: bytes | str) -> bytes:
    if not isinstance(key, (bytes, str)):
        raise TypeError(f"Key must be bytes or str, not {type(key).__name__}")
    try:
        return as_bytes(key)
    except UnicodeEncodeError:
        pass
    # raised here and not above: the original error holds the whole key
    raise InvalidKeyError("Key cannot be encoded as UTF-8")


def write_private_pem(key: Any) -> bytes:
    """Write a private key of cryptography in PEM format (PKCS8)."""
    pem: bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pem


def write_public_pem(key: Any) -> bytes:
    """Write a public key of cryptography in PEM format (SubjectPublicKeyInfo)."""
    pem: bytes = key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem


class OctKey(Key):
    """A secret for the HMAC algorithms. Whoever can verify a token with it can also sign."""

    name = "oct"
    description = "Octet sequence key for HMAC algorithms"
    algorithms = ("HS256", "HS384", "HS512")

    # the size of the hash output, which a secret must have (RFC 7518, section 3.2)
    _BYTES_BY_ALGORITHM: ClassVar[dict[str, int]] = {
        "HS256": 32,
        "HS384": 48,
        "HS512": 64,
    }
    _MIN_BYTES: ClassVar[int] = min(_BYTES_BY_ALGORITHM.values())

    @classmethod
    def import_signing_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        return cls.import_key(key, allow_weak=allow_weak)

    @classmethod
    def import_verifying_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        return cls.import_key(key, allow_weak=allow_weak)

    def _prepare_key(
        self,
        private_key: bytes | None = None,
        public_key: bytes | None = None,
        derive_public_key: bool = True,
    ) -> None:
        if public_key is not None:
            raise InvalidKeyError("An HMAC secret has no public part")
        secret_key = private_key or b""
        other_kind = describe_key(secret_key)
        if other_kind is not None:
            raise InvalidKeyError(
                f"The specified key is {other_kind} and must not be used as an HMAC secret"
            )
        if len(secret_key) < self._MIN_BYTES:
            self._refuse_weak_key(
                f"HMAC key size is {len(secret_key) * 8} bits. "
                f"Key size must be >= {self._MIN_BYTES * 8} bits for security",
            )
        self._private_key = secret_key

    def _get_fitting_algorithms(self) -> tuple[str, ...]:
        if self.allow_weak:
            return self.algorithms
        size = len(self.private_key)
        return tuple(
            name for name, least in self._BYTES_BY_ALGORITHM.items() if size >= least
        )

    @classmethod
    def generate(cls, key_size: int = 32, *, human_readable: bool = True) -> Self:
        """Generate a random symmetric key.

        Args:
            key_size: The number of random bytes, at least 32 (256 bits), the default.
                      RFC 7518 asks for the size of the hash of the algorithm:
                      - 32 bytes (256 bits) for HS256
                      - 48 bytes (384 bits) for HS384
                      - 64 bytes (512 bits) for HS512
            human_readable: If True, returns key as hex string (default).
                           If False, returns raw bytes.

        Returns:
            A new OctKey instance with a randomly generated key.
        """
        if key_size < cls._MIN_BYTES:  # in hex, the key would look twice as long
            raise InvalidKeyError(
                f"HMAC key must have {cls._MIN_BYTES} random bytes or more"
            )
        random_key_bytes = secrets.token_bytes(key_size)
        random_key = random_key_bytes.hex() if human_readable else random_key_bytes
        return cls.import_key(random_key, None)


MLDSAPrivateKey = (
    mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey
)
MLDSAPublicKey = mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey

PrivateKeyType = TypeVar(
    "PrivateKeyType",
    bound=rsa.RSAPrivateKey
    | ec.EllipticCurvePrivateKey
    | ed25519.Ed25519PrivateKey
    | ed448.Ed448PrivateKey
    | MLDSAPrivateKey,
)
PublicKeyType = TypeVar(
    "PublicKeyType",
    bound=rsa.RSAPublicKey
    | ec.EllipticCurvePublicKey
    | ed25519.Ed25519PublicKey
    | ed448.Ed448PublicKey
    | MLDSAPublicKey,
)


class AsymmetricKey(Key, Generic[PrivateKeyType, PublicKeyType]):
    """Base class of the keys with a private part, which signs, and a public part, which
    verifies."""

    _private_key_types: ClassVar[tuple[type, ...]]
    _public_key_types: ClassVar[tuple[type, ...]]

    def __init__(self) -> None:
        self._private_key_obj: PrivateKeyType | None = None
        self._public_key_obj: PublicKeyType | None = None

    def _check_key_security(self, key: PrivateKeyType | PublicKeyType) -> None:
        """Refuse a key that is not safe. There is nothing to check by default."""

    @classmethod
    def import_signing_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        return cls.import_private_key(key, allow_weak=allow_weak)

    @classmethod
    def import_verifying_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        return cls.import_public_key(key, allow_weak=allow_weak)

    @classmethod
    def import_private_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        """Make a key from a private key in PEM format, without its public part."""
        return cls.import_key(key, None, derive_public_key=False, allow_weak=allow_weak)

    @classmethod
    def import_public_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        """Make a key from a public key in PEM format, which can only verify."""
        return cls.import_key(None, key, allow_weak=allow_weak)

    def _prepare_key(
        self,
        private_key: bytes | None = None,
        public_key: bytes | None = None,
        derive_public_key: bool = True,
    ) -> None:
        # Private key loading
        if private_key is not None:
            self._private_key_obj = self._load_pem_private_key(private_key)
            self._private_key = private_key
            self._check_key_security(self._private_key_obj)

            # load public key from private key derivation if not provided
            if public_key is None and derive_public_key:
                derived_obj, derived_pem = self._derive_public_key_from_private()
                self._public_key_obj = derived_obj
                self._public_key = derived_pem

            if public_key is not None:
                # check public key matches derived from private key
                loaded_public_key_obj = self._load_pem_public_key(public_key)
                derived_obj, derived_pem = self._derive_public_key_from_private()
                if derived_obj != loaded_public_key_obj:
                    raise InvalidKeyError(
                        "Provided public key does not match the public key derived "
                        "from the private key"
                    )
                self._public_key_obj = loaded_public_key_obj
                self._public_key = public_key

        # Public key loading
        if private_key is None and public_key is not None:
            # Load public key
            self._public_key_obj = self._load_pem_public_key(public_key)
            self._public_key = public_key
            self._check_key_security(self._public_key_obj)

    def _load_pem_private_key(self, private_key: bytes) -> PrivateKeyType:
        if not is_pem_format(private_key):
            raise InvalidKeyError(
                f"{self.name} private key must be in PEM format (BEGIN PRIVATE KEY)"
            )

        try:
            loaded_key = serialization.load_pem_private_key(
                private_key.strip(), password=None
            )

            if not isinstance(loaded_key, self._private_key_types):
                raise InvalidKeyError(f"Key must be an {self.name} private key")

            return cast("PrivateKeyType", loaded_key)
        except (ValueError, TypeError, UnsupportedAlgorithm) as e:
            raise InvalidKeyError(f"Unable to parse {self.name} private key: {e}") from e

    def _load_pem_public_key(self, public_key: bytes) -> PublicKeyType:
        if not is_pem_format(public_key):
            raise InvalidKeyError(
                f"{self.name} public key must be in PEM format (BEGIN PUBLIC KEY)"
            )

        try:
            loaded_key = serialization.load_pem_public_key(public_key.strip())

            if not isinstance(loaded_key, self._public_key_types):
                raise InvalidKeyError(f"Key must be an {self.name} public key")

            return cast("PublicKeyType", loaded_key)
        except (ValueError, TypeError, UnsupportedAlgorithm) as e:
            raise InvalidKeyError(f"Unable to parse {self.name} public key: {e}") from e

    def _derive_public_key_from_private(self) -> tuple[PublicKeyType, bytes]:
        """Derive public key from the loaded private key."""
        if self._private_key_obj is None:
            raise InvalidKeyError("Cannot derive public key without a private key")
        derived_public_key_obj = cast("PublicKeyType", self._private_key_obj.public_key())
        return derived_public_key_obj, write_public_pem(derived_public_key_obj)

    def _get_private_key_obj(self) -> PrivateKeyType:
        """Get the private key of cryptography, for signing."""
        if self._private_key_obj is None:
            raise InvalidKeyError(
                "This key does not have a private part, which signing needs"
            )
        return self._private_key_obj

    def _get_public_key_obj(self) -> PublicKeyType:
        """Get the public key of cryptography, for verifying."""
        if self._public_key_obj is None:
            raise InvalidKeyError(
                "This key does not have a public part, which verifying needs"
            )
        return self._public_key_obj

    @property
    def has_private_part(self) -> bool:
        """Whether the key can sign."""
        return self._private_key_obj is not None

    def get_public_key(self) -> Self:
        """Make a key that only has the public part of this one, for verifying tokens."""
        key = type(self)()
        key._public_key_obj = self._get_or_derive_public_key_obj()
        key._public_key = self.public_key or self.export_public_key_pem()
        key.allow_weak = self.allow_weak
        key.kid = self.kid
        key.alg = self.alg
        return key

    def _get_or_derive_public_key_obj(self) -> PublicKeyType:
        """Get the public part of the key, also when only its private part was loaded."""
        if self._public_key_obj is None and self._private_key_obj is not None:
            return self._derive_public_key_from_private()[0]
        return self._get_public_key_obj()

    def export_private_key_pem(self) -> bytes:
        """Write the private key in PEM format (PKCS8)."""
        return write_private_pem(self._get_private_key_obj())

    def export_public_key_pem(self) -> bytes:
        """Write the public key in PEM format (SubjectPublicKeyInfo).

        It is derived from the private key if only this one is loaded.
        """
        return write_public_pem(self._get_or_derive_public_key_obj())


class RSAKey(AsymmetricKey[rsa.RSAPrivateKey, rsa.RSAPublicKey]):
    """A key for the RSA algorithms, with a PKCS1 v1.5 padding (RS256) or PSS (PS256)."""

    name = "RSA"
    description = "RSA key for RSASSA-PKCS1-v1_5 and RSASSA-PSS algorithms"
    algorithms = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")
    _MIN_BITS: ClassVar[int] = 2048
    _private_key_types = (rsa.RSAPrivateKey,)
    _public_key_types = (rsa.RSAPublicKey,)

    @classmethod
    def generate(cls, key_size: Literal[2048, 3072, 4096] = 3072) -> Self:
        """Generate a new RSA key pair.

        Args:
            key_size: The size of the key in bits. Only use 2048 for a system that cannot
                      use a larger key.
        """
        if key_size < cls._MIN_BITS:
            raise InvalidKeyError(f"RSA key must have {cls._MIN_BITS} bits or more")
        private_key_obj = rsa.generate_private_key(
            public_exponent=65537, key_size=key_size
        )

        return cls.import_key(private_key=write_private_pem(private_key_obj))

    def _check_key_security(self, key: rsa.RSAPrivateKey | rsa.RSAPublicKey) -> None:
        public_key = key.public_key() if isinstance(key, rsa.RSAPrivateKey) else key
        numbers = public_key.public_numbers()
        # with an exponent of 1, anyone can make a signature. Some versions of cryptography
        # load such a key.
        if numbers.e < 3 or numbers.e % 2 == 0 or numbers.n % 2 == 0:
            raise InvalidKeyError("RSA key has an invalid exponent or modulus")
        if key.key_size < self._MIN_BITS:
            self._refuse_weak_key(
                f"RSA key size is {key.key_size} bits. "
                f"Key size must be >= {self._MIN_BITS} bits for security",
            )


class Curve(NamedTuple):
    """A curve of ECDSA, and its names."""

    algorithm: str
    jwk_name: str
    curve: ec.EllipticCurve


EC_CURVES = (
    Curve("ES256", "P-256", ec.SECP256R1()),
    Curve("ES256K", "secp256k1", ec.SECP256K1()),
    Curve("ES384", "P-384", ec.SECP384R1()),
    Curve("ES512", "P-521", ec.SECP521R1()),
)


class ECKey(AsymmetricKey[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]):
    """A key for the ECDSA algorithms. Each curve has its own algorithm."""

    name = "EC"
    description = (
        "Elliptic Curve key for ECDSA algorithms with curve secp256r1 (P-256), "
        "secp256k1, secp384r1 (P-384), and secp521r1 (P-521)"
    )
    algorithms = ("ES256", "ES256K", "ES384", "ES512")
    _private_key_types = (ec.EllipticCurvePrivateKey,)
    _public_key_types = (ec.EllipticCurvePublicKey,)

    def _get_fitting_algorithms(self) -> tuple[str, ...]:
        return tuple(
            algorithm
            for algorithm, _, curve in EC_CURVES
            if curve.name == self.curve_name
        )

    @classmethod
    def generate(
        cls,
        curve: ec.EllipticCurve
        | Literal[
            # for ES256 algorithm
            "ES256",
            "secp256r1",
            "P-256",
            # for ES256K algorithm
            "ES256K",
            "secp256k1",
            # for ES384 algorithm
            "ES384",
            "secp384r1",
            "P-384",
            # for ES512 algorithm
            "ES512",
            "secp521r1",
            "P-521",
        ],
    ) -> Self:
        """Generate a new EC key pair.

        Args:
            curve: The elliptic curve to use. Can be an EllipticCurve instance,
                   a curve name: "P-256", "P-384", "P-521", "secp256r1",
                   "secp384r1", "secp521r1", "secp256k1",
                   or an algorithm name: "ES256", "ES256K", "ES384", "ES512".
        """

        if isinstance(curve, str):
            curves = {
                name: known.curve
                for known in EC_CURVES
                for name in (known.algorithm, known.jwk_name, known.curve.name)
            }
            if curve not in curves:
                raise InvalidKeyError(
                    f"Unsupported curve: {curve}. Supported curves: {', '.join(curves)}"
                )
            curve = curves[curve]
        elif not isinstance(curve, ec.EllipticCurve):
            raise InvalidKeyError(
                "curve must be an instance of EllipticCurve or a valid curve name"
            )

        private_key_obj = ec.generate_private_key(curve)

        return cls.import_key(private_key=write_private_pem(private_key_obj))

    @property
    def curve_name(self) -> str:
        """The name of the curve, such as "secp256r1"."""
        if self._private_key_obj is not None:
            return self._private_key_obj.curve.name
        assert self._public_key_obj is not None
        return self._public_key_obj.curve.name

    @property
    def curve_key_size(self) -> int:
        """The size in bits of the numbers of the curve."""
        if self._private_key_obj is not None:
            return self._private_key_obj.curve.key_size
        assert self._public_key_obj is not None
        return self._public_key_obj.curve.key_size


def _small_order_points(p: int, *others: int) -> frozenset[int]:
    """Get the y coordinates of the points of small order, for which anyone can forge a
    signature. p and p + 1 are other ways to write 0 and 1."""
    return frozenset({0, 1, p - 1, p, p + 1, *others, *(p - y for y in others)})


_ED25519_Y8 = 0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826
_ED25519_SMALL_ORDER = _small_order_points(2**255 - 19, _ED25519_Y8)
_ED448_SMALL_ORDER = _small_order_points(2**448 - 2**224 - 1)


class OKPKey(
    AsymmetricKey[
        ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey,
        ed25519.Ed25519PublicKey | ed448.Ed448PublicKey,
    ]
):
    """A key for the EdDSA algorithms, Ed25519 and Ed448."""

    name = "OKP"
    description = "Octet Key Pair for EdDSA algorithms (Ed25519, Ed448)"
    algorithms = ("Ed25519", "Ed448")
    _private_key_types = (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)
    _public_key_types = (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)

    def _get_fitting_algorithms(self) -> tuple[str, ...]:
        return (self.curve_name,)

    @property
    def curve_name(self) -> str:
        """The name of the curve, "Ed25519" or "Ed448"."""
        is_ed25519 = isinstance(
            self._private_key_obj or self._public_key_obj,
            (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey),
        )
        return "Ed25519" if is_ed25519 else "Ed448"

    @classmethod
    def generate(cls, curve: Literal["Ed25519", "Ed448"]) -> Self:
        """Generate a new OKP key pair.

        Args:
            curve: The EdDSA curve to use: "Ed25519" or "Ed448".
        """

        private_key_obj: ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey
        if curve == "Ed25519":
            private_key_obj = ed25519.Ed25519PrivateKey.generate()
        elif curve == "Ed448":
            private_key_obj = ed448.Ed448PrivateKey.generate()
        else:
            raise InvalidKeyError(
                f"Unsupported OKP algorithm: {curve}. "
                "Supported algorithms: Ed25519, Ed448"
            )

        return cls.import_key(private_key=write_private_pem(private_key_obj))

    def _check_key_security(
        self,
        key: ed25519.Ed25519PrivateKey
        | ed448.Ed448PrivateKey
        | ed25519.Ed25519PublicKey
        | ed448.Ed448PublicKey,
    ) -> None:
        if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
            return
        # anyone can forge a signature for a public key of small order, and cryptography
        # loads it
        raw = bytearray(key.public_bytes_raw())
        raw[-1] &= 0x7F  # the last bit is the sign, the others are the y coordinate
        small_order = (
            _ED25519_SMALL_ORDER
            if isinstance(key, ed25519.Ed25519PublicKey)
            else _ED448_SMALL_ORDER
        )
        if int.from_bytes(raw, "little") in small_order:
            raise InvalidKeyError("OKP public key is a point of small order")


class MLDSASize(NamedTuple):
    """A size of ML-DSA (FIPS 204)."""

    private_key_type: type[MLDSAPrivateKey]
    public_key_type: type[MLDSAPublicKey]
    public_key_bytes: int


ML_DSA_SIZES = {
    "ML-DSA-44": MLDSASize(mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 1312),
    "ML-DSA-65": MLDSASize(mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952),
    "ML-DSA-87": MLDSASize(mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592),
}


class AKPKey(AsymmetricKey[MLDSAPrivateKey, MLDSAPublicKey]):
    """A key for the ML-DSA algorithms, which quantum computers do not break. Each size has
    its own algorithm."""

    name = "AKP"
    description = "Algorithm Key Pair for ML-DSA algorithms"
    algorithms = tuple(ML_DSA_SIZES)
    _private_key_types = tuple(size.private_key_type for size in ML_DSA_SIZES.values())
    _public_key_types = tuple(size.public_key_type for size in ML_DSA_SIZES.values())

    def _get_fitting_algorithms(self) -> tuple[str, ...]:
        key = self._private_key_obj or self._public_key_obj
        return tuple(
            algorithm
            for algorithm, (private_key_type, public_key_type, _) in ML_DSA_SIZES.items()
            if isinstance(key, (private_key_type, public_key_type))
        )

    @classmethod
    def generate(
        cls, algorithm: Literal["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] = "ML-DSA-65"
    ) -> Self:
        """Generate a new AKP key pair.

        Args:
            algorithm: The algorithm of the key: "ML-DSA-44", "ML-DSA-65" or "ML-DSA-87".
                       A larger one is stronger, and makes longer tokens.
        """
        if algorithm not in cls.algorithms:
            raise InvalidKeyError(
                f"Unsupported AKP algorithm: {algorithm}. "
                f"Supported algorithms: {', '.join(cls.algorithms)}"
            )
        try:
            private_key_obj = ML_DSA_SIZES[algorithm].private_key_type.generate()
        except UnsupportedAlgorithm as e:
            raise AlgorithmNotSupportedError(
                f"The installed version of cryptography cannot use {algorithm}: "
                "it needs OpenSSL 3.5 or later"
            ) from e

        return cls.import_key(private_key=write_private_pem(private_key_obj))

    def _load_pem_private_key(self, private_key: bytes) -> MLDSAPrivateKey:
        try:
            return super()._load_pem_private_key(private_key)
        except InvalidKeyError as e:
            if not isinstance(e.__cause__, ValueError) or b"PRIVATE" not in private_key:
                raise
            # by default, OpenSSL writes the seed of the key and also what it computes from
            # it, which cryptography does not read
            raise InvalidKeyError(
                f"{e.error}. If OpenSSL made this key, only keep its seed: openssl pkey "
                "-in key.pem -provparam ml-dsa.output_formats=seed-only -out seed.pem"
            ) from e.__cause__

    def _check_key_security(self, key: MLDSAPrivateKey | MLDSAPublicKey) -> None:
        if isinstance(key, MLDSAPrivateKey):
            return
        # a public key made of zeros after its first 32 bytes protects nothing, and
        # cryptography loads it
        if not any(key.public_bytes_raw()[32:]):
            raise InvalidKeyError("AKP public key is made of zeros")
