"""Several keys, among which a token names the one that verifies it (RFC 7517, section 5)."""

from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from copy import copy
from typing import Any, NamedTuple

from superjwt.exceptions import InvalidAlgorithmError, InvalidKeyError, UnknownKeyError
from superjwt.jwk import PRIVATE_MEMBERS, export_jwk, import_jwk
from superjwt.keys import AsymmetricKey, Key, OctKey, RSAKey
from superjwt.shared import Alg
from superjwt.utils import as_bytes, parse_json_object, trim_str


# limits for the keys that someone else publishes, far above what is seen in practice:
# each of them costs time when it is read, and a large RSA key each time it is used
MAX_PUBLISHED_KEYS = 256
MAX_PUBLISHED_RSA_BITS = 8192
MAX_PUBLISHED_RSA_EXPONENT_BITS = 32


class SkippedKey(NamedTuple):
    """A key of a published set that is not used, and why."""

    kid: str | None
    reason: str


class KeySet:
    """The keys that can verify a token, to use with decode_with_key_set().

    Each key has a name, its 'kid', and a single algorithm. A set only has the public part
    of the keys, or secrets for HMAC algorithms. It does not change: it has its own copy of
    the keys, and gives copies.
    """

    def __init__(self, keys: Iterable[Key]):
        """Make a set from your own keys.

        Every key needs an 'alg' if several algorithms can use it, and a 'kid' if there are
        several keys. Any fault raises an InvalidKeyError.
        """
        self.skipped: tuple[SkippedKey, ...] = ()
        self._keys: dict[str | None, tuple[Key, str]] = {}

        keys = tuple(keys)
        if not keys:
            raise InvalidKeyError("Set has no key")
        for key in keys:
            if not isinstance(key, Key):
                raise InvalidKeyError("Set must be made of keys, such as an ECKey")
            if key.kid is None and len(keys) > 1:
                raise InvalidKeyError(
                    "Key has no 'kid', which a set of several keys needs"
                )
            if key.kid in self._keys:
                raise InvalidKeyError(f"Several keys have the 'kid' {_shown(key.kid)}")
            if len(key.usable_algorithms) != 1:
                raise InvalidKeyError(
                    f"Key with the 'kid' {_shown(key.kid)} can be used with "
                    f"{len(key.usable_algorithms)} algorithms: choose one with key.alg"
                )
            self._keys[key.kid] = (
                _get_verifying_key(key),
                key.usable_algorithms[0],
            )

        if len({isinstance(key, OctKey) for key in self}) > 1:
            raise InvalidKeyError("Set must not have both HMAC secrets and public keys")

    @classmethod
    def from_jwks(
        cls, jwks: Mapping[str, Any] | str | bytes, algorithms: Iterable[Alg | str]
    ) -> "KeySet":
        """Make a set from the keys that someone else publishes, such as an identity provider.

        Args:
            jwks: The published document, as a dict or as its JSON text.
            algorithms: The algorithms that this publisher is expected to use, for instance
                [Alg.RS256]. HMAC algorithms are refused: a published key is not a secret.

        A key that cannot be used is left out, and listed with a reason in the attribute
        'skipped'. An InvalidKeyError is raised if no key is left.
        """
        allowed = _read_allowed_algorithms(algorithms)
        keys: list[Key] = []
        skipped: list[SkippedKey] = []

        published = _read_document(jwks)
        kids = [jwk.get("kid") if isinstance(jwk, Mapping) else None for jwk in published]
        kids = [kid if isinstance(kid, str) else None for kid in kids]
        copies = Counter(kids)
        for kid, jwk in zip(kids, published, strict=True):
            try:
                if kid is not None and copies[kid] > 1:
                    raise InvalidKeyError("Several keys have this 'kid'")
                keys.append(_import_published_key(jwk, allowed))
            except InvalidKeyError as e:
                skipped.append(SkippedKey(kid, e.error))

        if len(keys) > 1:
            unnamed = [key for key in keys if key.kid is None]
            keys = [key for key in keys if key.kid is not None]
            skipped += [SkippedKey(None, "Key has no 'kid'") for _ in unnamed]
        if not keys:
            reasons = "; ".join(dict.fromkeys(reason for _, reason in skipped))
            raise InvalidKeyError(
                f"No published key can be used. {trim_str(reasons, 500)}"
            )

        key_set = cls(keys)
        key_set.skipped = tuple(skipped)
        return key_set

    def find(self, kid: str | None) -> tuple[Key, str]:
        """Get the key that a token names, and the only algorithm that it can be used with.

        A token that names no key can only be verified if there is a single key.
        """
        if kid is None and len(self._keys) == 1:
            key, algorithm = next(iter(self._keys.values()))
        elif kid is None or kid not in self._keys:
            raise UnknownKeyError(kid)
        else:
            key, algorithm = self._keys[kid]
        return copy(key), algorithm

    def to_jwks(self) -> dict[str, Any]:
        """Write the set as a dict to publish. It never has the private part of a key."""
        return {"keys": [export_jwk(key) for key in self]}

    def __iter__(self) -> Iterator[Key]:
        return (copy(key) for key, _ in self._keys.values())

    def __len__(self) -> int:
        return len(self._keys)

    def __repr__(self) -> str:
        keys = {kid: algorithm for kid, (_, algorithm) in self._keys.items()}
        return f"{type(self).__name__}({keys})"


def _shown(kid: str | None) -> str:
    return repr(kid if kid is None else trim_str(kid, 64))


def _get_verifying_key(key: Key) -> Key:
    if isinstance(key, AsymmetricKey) and key.has_private_part:
        return key.get_public_key()
    if key.key_ops is not None and "verify" not in key.key_ops:
        raise InvalidKeyError(
            f"Key with the 'kid' {_shown(key.kid)} cannot verify: see its 'key_ops'"
        )
    return copy(key)


def _read_allowed_algorithms(algorithms: Iterable[Alg | str]) -> frozenset[str]:
    if isinstance(algorithms, str):  # an Alg is a str too
        raise TypeError("Algorithms must be a list, such as [Alg.RS256]")
    allowed = frozenset(Alg.get_algorithm(algorithm).name for algorithm in algorithms)
    if not allowed:
        raise InvalidAlgorithmError("At least one algorithm must be allowed")
    if not allowed.isdisjoint(OctKey.algorithms):
        raise InvalidAlgorithmError(
            "HMAC algorithms cannot be used with published keys, which are not secret"
        )
    return allowed


def _read_document(jwks: Mapping[str, Any] | str | bytes) -> list[Any]:
    if isinstance(jwks, (str, bytes)):
        try:
            jwks = parse_json_object(as_bytes(jwks), unique_names=True)
        except (TypeError, ValueError) as e:
            raise InvalidKeyError("Set of keys is not a valid JSON object") from e
    keys = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(keys, list):
        raise InvalidKeyError("Set of keys must be an object with a list named 'keys'")
    if len(keys) > MAX_PUBLISHED_KEYS:
        raise InvalidKeyError(f"Set has more than {MAX_PUBLISHED_KEYS} keys")
    return keys


def _import_published_key(jwk: Any, allowed: frozenset[str]) -> Key:
    if not isinstance(jwk, Mapping):
        raise InvalidKeyError("Key is not a JSON object")
    if jwk.get("kty") == "oct" or not PRIVATE_MEMBERS.isdisjoint(jwk):
        raise InvalidKeyError("Key is a secret, or has its private part")

    key = import_jwk(jwk)

    if key.key_ops is not None and "verify" not in key.key_ops:
        raise InvalidKeyError("Key cannot verify: see its 'key_ops'")
    if isinstance(key, RSAKey):
        numbers = key._get_public_key().public_numbers()
        if (
            numbers.n.bit_length() > MAX_PUBLISHED_RSA_BITS
            or numbers.e.bit_length() > MAX_PUBLISHED_RSA_EXPONENT_BITS
        ):
            raise InvalidKeyError("RSA key is too large")

    usable = [name for name in key.usable_algorithms if name in allowed]
    if not usable:
        raise InvalidKeyError("Key is not for one of the allowed algorithms")
    if len(usable) > 1:
        raise InvalidKeyError("Key has no 'alg', and several allowed algorithms fit it")
    key.alg = usable[0]
    return key
