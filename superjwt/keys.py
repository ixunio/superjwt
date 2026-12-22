import base64
import secrets
import warnings
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, ClassVar, Generic, Literal, Self, TypeVar, cast

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from superjwt.exceptions import InvalidKeyError, KeyLengthSecurityWarning, SuperJWTError
from superjwt.utils import (
    LEADING_BLANKS,
    as_bytes,
    can_be_utf8,
    is_jwk_format,
    is_pem_format,
    is_ssh_key,
    trim_str,
)


class Key(ABC):
    name: ClassVar[str]
    description: ClassVar[str]
    algorithms: ClassVar[tuple[str, ...]]

    # set by the caller, for a key that cannot be replaced yet
    allow_weak: bool = False

    _kid: str | None = None
    _alg: str | None = None
    _key_ops: frozenset[str] | None = None

    def __init__(self) -> None:
        self.private_key = b""
        self.public_key = b""

    @property
    def kid(self) -> str | None:
        """The name of the key, for a token to say with which key it was signed."""
        return self._kid

    @kid.setter
    def kid(self, kid: str | None) -> None:
        if kid is not None and not isinstance(kid, str):
            raise InvalidKeyError("Key ID 'kid' must be a text")
        if kid is not None and not can_be_utf8(kid):
            raise InvalidKeyError("Key ID 'kid' has a character that UTF-8 cannot write")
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
            raise InvalidKeyError(
                "Algorithm 'EdDSA' is not supported: it was replaced by 'Ed25519' and "
                "'Ed448' (RFC 9864)"
            )
        shown = trim_str(alg, 16) if isinstance(alg, str) else type(alg)
        raise InvalidKeyError(f"Algorithm '{shown}' cannot be used with this key")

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
            raise InvalidKeyError("'key_ops' must be a list of different texts")
        if {"sign", "verify"}.isdisjoint(key_ops):
            raise InvalidKeyError("Key is not for signatures, as its 'key_ops' show")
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
        """Make a Key instance from the component needed for signing the JWT.

        For symmetric keys: requires the secret key.
        For asymmetric keys: requires the private key.
        """
        raise NotImplementedError(
            f"{cls.__name__} must implement import_signing_key()"
        )  # pragma: no cover

    @classmethod
    @abstractmethod
    def import_verifying_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        """Make a Key instance from the component needed for JWT verification.

        For symmetric keys: requires the secret key.
        For asymmetric keys: requires the public key.
        """
        raise NotImplementedError(
            f"{cls.__name__} must implement import_verifying_key()"
        )  # pragma: no cover

    @classmethod
    @abstractmethod
    def generate(cls, *args: Any, **kwargs: Any) -> Self:
        """Generate a new Key instance."""
        raise NotImplementedError(
            f"{cls.__name__} must implement generate()"
        )  # pragma: no cover

    @abstractmethod
    def _prepare_key(
        self,
        private_key: bytes | None = None,
        public_key: bytes | None = None,
        derive_public_key: bool = True,
    ) -> None:
        """Prepare the key instance by loading the provided key components."""
        raise NotImplementedError(
            f"{self.__class__.__name__} must implement _prepare_key()"
        )  # pragma: no cover

    def _refuse_weak_key(self, message: str, stacklevel: int) -> None:
        if not self.allow_weak:
            raise InvalidKeyError(
                f"{message}. If it cannot be replaced yet, import it with allow_weak=True"
            )
        warnings.warn(message, KeyLengthSecurityWarning, stacklevel=stacklevel)

    @classmethod
    def import_key(
        cls,
        private_key: bytes | str | None = None,
        public_key: bytes | str | None = None,
        derive_public_key: bool = True,
        *,
        allow_weak: bool = False,
    ) -> Self:
        """Make a Key instance by importing key(s).

        When importing an asymmetric key, if only the private key is provided,
        the public key will be derived from it unless derive_public_key is False.
        If both private_key and public_key are provided, they must match.

        A key that is too short to be safe is refused. With allow_weak, it is accepted with a
        warning: this is for a key that cannot be replaced yet.
        """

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
    try:
        return as_bytes(key)
    except UnicodeEncodeError:
        pass
    # raised here and not above: the original error holds the whole key
    raise InvalidKeyError("Key has a character that UTF-8 cannot write")


def _is_der_key(data: bytes) -> bool:
    """Return True if data is an asymmetric key or an x509 certificate in DER format."""
    if len(data) < 2 or data[0] != 0x30:  # not an ASN.1 SEQUENCE
        return False

    # ignore what follows the SEQUENCE, like the end of line of a text file
    header, length = 2, data[1]
    if length & 0x80:
        header += length & 0x7F
        length = int.from_bytes(data[2:header], "big")
    data = data[: header + length]

    from cryptography import x509  # slow to import

    def load_private_key(data: bytes) -> object:
        return serialization.load_der_private_key(data, password=None)

    for load in (
        serialization.load_der_public_key,
        load_private_key,
        x509.load_der_x509_certificate,
        x509.load_der_x509_csr,
    ):
        try:
            load(data)
        except ValueError:
            continue
        except UnsupportedAlgorithm:  # a key, of a type that cryptography does not have
            pass
        except TypeError:  # a private key encrypted with a password
            pass
        return True
    return False


_AROUND_A_KEY = LEADING_BLANKS + b"\"'"


def get_readings(data: bytes) -> list[bytes]:
    """Get a secret as it is, and what is inside if it is the content of a key file with
    something around it, in UTF-16, or in Base64 as in many environment variables."""
    readings = [data]
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        readings.append(data.decode("utf-16", "ignore").encode("utf-8", "ignore"))
    text = data.lstrip(_AROUND_A_KEY)
    if text != data:
        readings.append(text)
    encoded = b"".join(text.rstrip(_AROUND_A_KEY).split()).rstrip(b"=")
    try:
        decoded = base64.b64decode(
            encoded.replace(b"-", b"+").replace(b"_", b"/") + b"=" * (-len(encoded) % 4),
            validate=True,
        )
    except ValueError:
        return readings
    return [*readings, decoded]


def is_asymmetric_key(readings: list[bytes]) -> bool:
    """Return True if a secret is recognized as an asymmetric key or an x509 certificate.

    This protects from a mistake, in the formats in which such a key is usually stored or
    published: PEM, DER and OpenSSH, as they are or in Base64. Some cannot be recognized,
    such as the 32 bytes of an Ed25519 key alone, which look like a secret.
    """
    return any(
        is_pem_format(reading) or is_ssh_key(reading) or _is_der_key(reading)
        for reading in readings
    )


class SymmetricKey(Key):
    # the shortest hash output of the HMAC algorithms (RFC 7518, section 3.2)
    MIN_BYTES: ClassVar[int] = 32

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
            raise SuperJWTError("Symmetric key should not have a public key component")
        secret_key = private_key or b""
        readings = get_readings(secret_key)
        if is_asymmetric_key(readings):
            raise InvalidKeyError(
                "The specified key is an asymmetric key or x509 certificate and"
                " should not be used as an HMAC secret."
            )
        if any(is_jwk_format(reading) for reading in readings):
            raise InvalidKeyError(
                "The specified key is the JSON text of a JWK or of a set of JWKs and"
                " should not be used as an HMAC secret."
            )
        if len(secret_key) < self.MIN_BYTES:
            self._refuse_weak_key(
                f"HMAC key size is {len(secret_key) * 8} bits. "
                f"Key size must be >= {self.MIN_BYTES * 8} bits for security",
                stacklevel=4,
            )
        self.private_key = secret_key


class OctKey(SymmetricKey):
    name = "oct"
    description = "Octet sequence key for HMAC algorithms"
    algorithms = ("HS256", "HS384", "HS512")

    def _get_fitting_algorithms(self) -> tuple[str, ...]:
        if self.allow_weak:
            return self.algorithms
        return tuple(
            name for name in self.algorithms if len(self.private_key) * 8 >= int(name[2:])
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
        if key_size < cls.MIN_BYTES:  # in hex, the key would look twice as long
            raise InvalidKeyError(
                f"HMAC key must have {cls.MIN_BYTES} random bytes or more"
            )
        random_key_bytes = secrets.token_bytes(key_size)
        random_key = random_key_bytes.hex() if human_readable else random_key_bytes
        return cls.import_key(random_key, None)


if TYPE_CHECKING:
    PrivateKeyType = TypeVar(
        "PrivateKeyType",
        bound=rsa.RSAPrivateKey
        | ec.EllipticCurvePrivateKey
        | ed25519.Ed25519PrivateKey
        | ed448.Ed448PrivateKey,
    )
    PublicKeyType = TypeVar(
        "PublicKeyType",
        bound=rsa.RSAPublicKey
        | ec.EllipticCurvePublicKey
        | ed25519.Ed25519PublicKey
        | ed448.Ed448PublicKey,
    )
else:  # pragma: no cover
    PrivateKeyType = TypeVar("PrivateKeyType")
    PublicKeyType = TypeVar("PublicKeyType")


class AsymmetricKey(Key, Generic[PrivateKeyType, PublicKeyType]):
    """Base class for asymmetric key types (RSA, EC, OKP)."""

    def __init__(self) -> None:
        super().__init__()

        self._private_key_obj: PrivateKeyType | None = None
        self._public_key_obj: PublicKeyType | None = None

    @property
    @abstractmethod
    def private_key_types(self) -> tuple[type, ...]:
        """Return tuple of valid private key types for isinstance checks."""
        ...  # pragma: no cover

    @property
    @abstractmethod
    def public_key_types(self) -> tuple[type, ...]:
        """Return tuple of valid public key types for isinstance checks."""
        ...  # pragma: no cover

    @abstractmethod
    def check_key_security(self, key: PrivateKeyType | PublicKeyType) -> None:
        """Check key for security issues, and refuse it if needed.

        Args:
            key: The key object to check (private or public)
        """  # pragma: no cover
        ...

    @abstractmethod
    def public_keys_match(self, key1: PublicKeyType, key2: PublicKeyType) -> bool:
        """Compare two public keys for equality."""
        ...  # pragma: no cover

    @classmethod
    def import_signing_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        return cls.import_private_key(key, allow_weak=allow_weak)

    @classmethod
    def import_verifying_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        return cls.import_public_key(key, allow_weak=allow_weak)

    @classmethod
    def import_private_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        """Make a Key instance from PEM private key."""
        return cls.import_key(key, None, derive_public_key=False, allow_weak=allow_weak)

    @classmethod
    def import_public_key(cls, key: bytes | str, *, allow_weak: bool = False) -> Self:
        """Make a Key instance from PEM public key."""
        return cls.import_key(None, key, allow_weak=allow_weak)

    def _prepare_key(
        self,
        private_key: bytes | None = None,
        public_key: bytes | None = None,
        derive_public_key: bool = True,
    ) -> None:
        # Private key loading
        if private_key is not None:
            self._private_key_obj = self._load_pem_private_key_common(private_key)
            self.private_key = private_key
            self.check_key_security(self._private_key_obj)

            # load public key from private key derivation if not provided
            if public_key is None and derive_public_key:
                derived_obj, derived_pem = self._derive_public_key_from_private()
                self._public_key_obj = derived_obj
                self.public_key = derived_pem

            if public_key is not None:
                # check public key matches derived from private key
                loaded_public_key_obj = self._load_pem_public_key_common(public_key)
                derived_obj, derived_pem = self._derive_public_key_from_private()
                if not self.public_keys_match(derived_obj, loaded_public_key_obj):
                    raise InvalidKeyError(
                        "Provided public key does not match the public key derived "
                        "from the private key"
                    )
                self._public_key_obj = loaded_public_key_obj
                self.public_key = public_key

        # Public key loading
        if private_key is None and public_key is not None:
            # Load public key
            self._public_key_obj = self._load_pem_public_key_common(public_key)
            self.public_key = public_key
            self.check_key_security(self._public_key_obj)

    def _load_pem_private_key_common(self, private_key: bytes) -> PrivateKeyType:
        """Common logic for loading a PEM-encoded private key."""
        if not is_pem_format(private_key):
            raise InvalidKeyError(
                f"{self.name} private key must be in PEM format (BEGIN PRIVATE KEY)"
            )

        try:
            loaded_key = serialization.load_pem_private_key(
                private_key.strip(), password=None, backend=default_backend()
            )

            if not isinstance(loaded_key, self.private_key_types):
                raise InvalidKeyError(f"Key must be an {self.name} private key")

            return cast("PrivateKeyType", loaded_key)
        except (ValueError, TypeError, UnsupportedAlgorithm) as e:
            raise InvalidKeyError(f"Unable to parse {self.name} private key: {e}") from e

    def _load_pem_public_key_common(self, public_key: bytes) -> PublicKeyType:
        """Common logic for loading a PEM-encoded public key."""
        if not is_pem_format(public_key):
            raise InvalidKeyError(
                f"{self.name} public key must be in PEM format (BEGIN PUBLIC KEY)"
            )

        try:
            loaded_key = serialization.load_pem_public_key(
                public_key.strip(), backend=default_backend()
            )

            if not isinstance(loaded_key, self.public_key_types):
                raise InvalidKeyError(f"Key must be an {self.name} public key")

            return cast("PublicKeyType", loaded_key)
        except (ValueError, TypeError, UnsupportedAlgorithm) as e:
            raise InvalidKeyError(f"Unable to parse {self.name} public key: {e}") from e

    def _derive_public_key_from_private(self) -> tuple[PublicKeyType, bytes]:
        """Derive public key from the loaded private key."""
        if self._private_key_obj is None:
            raise SuperJWTError("Cannot derive public key without a private key")
        derived_public_key_obj = cast("PublicKeyType", self._private_key_obj.public_key())
        derived_public_key_pem = derived_public_key_obj.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return derived_public_key_obj, derived_public_key_pem

    def _get_private_key(self) -> PrivateKeyType:
        """Get the cryptography private key object for signing."""
        if self._private_key_obj is None:
            raise SuperJWTError("This key does not have a private component for signing")
        return self._private_key_obj

    def _get_public_key(self) -> PublicKeyType:
        """Get the cryptography public key object for verification."""
        if self._public_key_obj is None:
            raise SuperJWTError(
                "This key does not have a public component for verification"
            )
        return self._public_key_obj

    @property
    def has_private_part(self) -> bool:
        return self._private_key_obj is not None

    def get_public_key(self) -> Self:
        """Make a key that only has the public part of this one, for verifying tokens."""
        key = type(self)()
        key._public_key_obj = self._get_or_derive_public_key()
        key.public_key = self.public_key or self.export_public_key_pem()
        key.allow_weak = self.allow_weak
        key.kid = self.kid
        key.alg = self.alg
        return key

    def _get_or_derive_public_key(self) -> PublicKeyType:
        """Get the public part of the key, also when only its private part was loaded."""
        if self._public_key_obj is None and self._private_key_obj is not None:
            return self._derive_public_key_from_private()[0]
        return self._get_public_key()

    def export_private_key_pem(self) -> bytes:
        """Export the private key as PEM-encoded PKCS8 format.

        Returns:
            bytes: The private key in PEM format (PKCS8)
        """
        private_key_obj = self._get_private_key()
        return private_key_obj.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def export_public_key_pem(self) -> bytes:
        """Export the public key as PEM-encoded SubjectPublicKeyInfo format.

        If only a private key is available, derives and exports the public key from it.

        Returns:
            bytes: The public key in PEM format (SubjectPublicKeyInfo)
        """
        public_key_obj = self._get_or_derive_public_key()
        return public_key_obj.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )


class RSAKey(AsymmetricKey["rsa.RSAPrivateKey", "rsa.RSAPublicKey"]):
    name = "RSA"
    description = "RSA key for RSASSA-PKCS1-v1_5 and RSASSA-PSS algorithms"
    algorithms = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")

    @classmethod
    def generate(cls, key_size: Literal[2048, 3072, 4096]) -> Self:
        """Generate a new RSA key pair.

        Args:
            key_size: The size of the key in bits.
                      Recommended values: 2048, 3072, 4096.
        """
        private_key_obj = rsa.generate_private_key(
            public_exponent=65537, key_size=key_size, backend=default_backend()
        )

        private_key_pem = private_key_obj.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        return cls.import_key(private_key=private_key_pem)

    @property
    def private_key_types(self) -> tuple[type, ...]:
        return (rsa.RSAPrivateKey,)

    @property
    def public_key_types(self) -> tuple[type, ...]:
        return (rsa.RSAPublicKey,)

    def check_key_security(self, key: rsa.RSAPrivateKey | rsa.RSAPublicKey) -> None:
        public_key = key.public_key() if isinstance(key, rsa.RSAPrivateKey) else key
        numbers = public_key.public_numbers()
        # with an exponent of 1, anyone can make a signature. Some versions of cryptography
        # load such a key.
        if numbers.e < 3 or numbers.e % 2 == 0 or numbers.n % 2 == 0:
            raise InvalidKeyError("RSA key has an invalid exponent or modulus")
        if key.key_size < 2048:
            self._refuse_weak_key(
                f"RSA key size is {key.key_size} bits. "
                "Key size must be >= 2048 bits for security",
                stacklevel=5,
            )

    def public_keys_match(self, key1: rsa.RSAPublicKey, key2: rsa.RSAPublicKey) -> bool:
        key1_numbers = key1.public_numbers()
        key2_numbers = key2.public_numbers()

        return key1_numbers.n == key2_numbers.n and key1_numbers.e == key2_numbers.e


class ECKey(AsymmetricKey["ec.EllipticCurvePrivateKey", "ec.EllipticCurvePublicKey"]):
    name = "EC"
    description = (
        "Elliptic Curve key for ECDSA algorithms with curve secp256r1 (P-256), "
        "secp256k1, secp384r1 (P-384), and secp521r1 (P-521)"
    )
    algorithms = ("ES256", "ES256K", "ES384", "ES512")
    _ALGORITHM_BY_CURVE: ClassVar[dict[str, str]] = {
        "secp256r1": "ES256",
        "secp256k1": "ES256K",
        "secp384r1": "ES384",
        "secp521r1": "ES512",
    }

    def _get_fitting_algorithms(self) -> tuple[str, ...]:
        algorithm = self._ALGORITHM_BY_CURVE.get(self.curve_name)
        return () if algorithm is None else (algorithm,)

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

        # Map string names to curve instances
        if isinstance(curve, str):
            curve_map: dict[str, ec.EllipticCurve] = {
                # by curve names
                "P-256": ec.SECP256R1(),
                "secp256r1": ec.SECP256R1(),
                "P-384": ec.SECP384R1(),
                "secp384r1": ec.SECP384R1(),
                "P-521": ec.SECP521R1(),
                "secp521r1": ec.SECP521R1(),
                "secp256k1": ec.SECP256K1(),
                # by algorithm names
                "ES256": ec.SECP256R1(),
                "ES256K": ec.SECP256K1(),
                "ES384": ec.SECP384R1(),
                "ES512": ec.SECP521R1(),
            }
            if curve not in curve_map:
                raise SuperJWTError(
                    f"Unsupported curve: {curve}. "
                    f"Supported curves: {', '.join(curve_map.keys())}"
                )
            curve = curve_map[curve]
        elif not isinstance(curve, ec.EllipticCurve):
            raise SuperJWTError(
                "curve must be an instance of EllipticCurve or a valid curve name"
            )

        private_key_obj = ec.generate_private_key(curve, default_backend())

        private_key_pem = private_key_obj.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        return cls.import_key(private_key=private_key_pem)

    @property
    def private_key_types(self) -> tuple[type, ...]:
        return (ec.EllipticCurvePrivateKey,)

    @property
    def public_key_types(self) -> tuple[type, ...]:
        return (ec.EllipticCurvePublicKey,)

    @property
    def curve_name(self) -> str:
        """Return the curve name of the key."""
        if self._private_key_obj is not None:
            return self._private_key_obj.curve.name
        assert self._public_key_obj is not None
        return self._public_key_obj.curve.name

    @property
    def curve_key_size(self) -> int:
        """Return the key size in bits of the curve."""
        if self._private_key_obj is not None:
            return self._private_key_obj.curve.key_size
        assert self._public_key_obj is not None
        return self._public_key_obj.curve.key_size

    def check_key_security(
        self, key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey
    ) -> None: ...

    def public_keys_match(
        self, key1: ec.EllipticCurvePublicKey, key2: ec.EllipticCurvePublicKey
    ) -> bool:
        """Compare two EC public keys for equality."""
        key1_numbers = key1.public_numbers()
        key2_numbers = key2.public_numbers()

        return (
            key1_numbers.x == key2_numbers.x
            and key1_numbers.y == key2_numbers.y
            and key1_numbers.curve.name == key2_numbers.curve.name
        )


def _small_order_points(p: int, *others: int) -> frozenset[int]:
    """The y coordinates of the few points that a multiplication brings back to the start.

    p and p + 1 are other ways to write 0 and 1.
    """
    return frozenset({0, 1, p - 1, p, p + 1, *others, *(p - y for y in others)})


_ED25519_Y8 = 0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826
_ED25519_SMALL_ORDER = _small_order_points(2**255 - 19, _ED25519_Y8)
_ED448_SMALL_ORDER = _small_order_points(2**448 - 2**224 - 1)


class OKPKey(
    AsymmetricKey[
        "ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey",
        "ed25519.Ed25519PublicKey | ed448.Ed448PublicKey",
    ]
):
    name = "OKP"
    description = "Octet Key Pair for EdDSA algorithms (Ed25519, Ed448)"
    algorithms = ("Ed25519", "Ed448")

    def _get_fitting_algorithms(self) -> tuple[str, ...]:
        is_ed25519 = isinstance(
            self._get_or_derive_public_key(), ed25519.Ed25519PublicKey
        )
        return ("Ed25519",) if is_ed25519 else ("Ed448",)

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
            raise SuperJWTError(
                f"Unsupported OKP algorithm: {curve}. "
                "Supported algorithms: Ed25519, Ed448"
            )

        private_key_pem = private_key_obj.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        return cls.import_key(private_key=private_key_pem)

    @property
    def private_key_types(self) -> tuple[type, ...]:
        return (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)

    @property
    def public_key_types(self) -> tuple[type, ...]:
        return (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)

    def check_key_security(
        self,
        key: ed25519.Ed25519PrivateKey
        | ed448.Ed448PrivateKey
        | ed25519.Ed25519PublicKey
        | ed448.Ed448PublicKey,
    ) -> None:
        if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
            return
        # for such a public key, that no private key gives, anyone can make a signature.
        # cryptography loads it.
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        y = int.from_bytes(
            raw[:-1] + bytes([raw[-1] & 0x7F]), "little"
        )  # without its sign
        if y in (
            _ED25519_SMALL_ORDER
            if isinstance(key, ed25519.Ed25519PublicKey)
            else _ED448_SMALL_ORDER
        ):
            raise InvalidKeyError("OKP public key is a point of small order")

    def public_keys_match(
        self,
        key1: ed25519.Ed25519PublicKey | ed448.Ed448PublicKey,
        key2: ed25519.Ed25519PublicKey | ed448.Ed448PublicKey,
    ) -> bool:
        """Compare two OKP public keys for equality."""
        # For EdDSA keys, compare the raw bytes representation
        key1_bytes = key1.public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        key2_bytes = key2.public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )

        return key1_bytes == key2_bytes
