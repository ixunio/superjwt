"""Read and write a key as a JSON Web Key (RFC 7517, RFC 7518, RFC 8037, RFC 8812)."""

import hashlib
import json
from collections.abc import Callable, Mapping
from math import isqrt
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from superjwt.exceptions import InvalidKeyError
from superjwt.keys import ECKey, Key, OctKey, OKPKey, RSAKey
from superjwt.utils import (
    as_bytes,
    encode_integer,
    parse_json_object,
    trim_str,
    urlsafe_b64decode,
    urlsafe_b64encode,
)


# name of the curve in a JWK -> curve, size in bytes of the numbers
EC_CURVES: dict[str, tuple[ec.EllipticCurve, int]] = {
    "P-256": (ec.SECP256R1(), 32),
    "P-384": (ec.SECP384R1(), 48),
    "P-521": (ec.SECP521R1(), 66),
    "secp256k1": (ec.SECP256K1(), 32),
}
RSA_PRIME_MEMBERS = ("p", "q", "dp", "dq", "qi")
PRIVATE_MEMBERS = frozenset({"k", "d", *RSA_PRIME_MEMBERS, "oth"})


def import_jwk(
    jwk: Mapping[str, Any] | str | bytes, *, allow_weak: bool = False
) -> OctKey | RSAKey | ECKey | OKPKey:
    """Make a key from a JWK, given as a dict or as its JSON text.

    The key has a private part if the JWK has one. It keeps the 'kid', the 'alg' and the
    'key_ops' of the JWK: a key with an 'alg' can only be used with this algorithm.

    This is for a key that you trust, such as your own.

    Raises an InvalidKeyError for anything that is not a correct key for signatures.
    """
    if isinstance(jwk, (str, bytes)):
        document = _read_document(jwk)
        if document is None:
            raise InvalidKeyError("JWK is not a valid JSON object")
        jwk = document
    elif not isinstance(jwk, Mapping):
        raise InvalidKeyError("JWK must be a dict or a JSON text")

    if jwk.get("use", "sig") != "sig":
        raise InvalidKeyError("JWK is not for signatures: its 'use' is not 'sig'")

    key_type = jwk.get("kty")
    if key_type == "oct":
        key: OctKey | RSAKey | ECKey | OKPKey = OctKey.import_key(
            _read_bytes(jwk, "k"), allow_weak=allow_weak
        )
    elif key_type == "RSA":
        key = RSAKey.import_key(*_as_pem(jwk, _read_rsa), allow_weak=allow_weak)
    elif key_type == "EC":
        key = ECKey.import_key(*_as_pem(jwk, _read_ec), allow_weak=allow_weak)
    elif key_type == "OKP":
        key = OKPKey.import_key(*_as_pem(jwk, _read_okp), allow_weak=allow_weak)
    else:
        raise InvalidKeyError(f"JWK has an unsupported type 'kty': {_shown(key_type)}")

    for name in ("kid", "alg", "key_ops"):
        if name in jwk:
            if jwk[name] is None:
                raise InvalidKeyError(f"JWK member '{name}' must not be null")
            setattr(key, name, jwk[name])
    return key


def export_jwk(key: Key, *, private: bool = False) -> dict[str, Any]:
    """Write the public part of a key as a JWK, or the whole key if private is True.

    The result only has values that json.dumps() can write.
    """
    jwk = _private_members(key) if private else _public_members(key)
    if key.kid is not None:
        jwk["kid"] = key.kid
    if len(key.usable_algorithms) == 1:
        jwk["alg"] = key.usable_algorithms[0]
    if private and key.key_ops is not None:
        jwk["key_ops"] = sorted(key.key_ops)
    else:
        jwk["use"] = "sig"
    return jwk


def jwk_thumbprint(key: Key) -> str:
    """Compute the SHA-256 thumbprint of a public key (RFC 7638), a good value for a 'kid'.

    A private key has the thumbprint of its public key.
    """
    members = _public_members(key)
    canonical = json.dumps(members, sort_keys=True, separators=(",", ":"))
    return _encode(hashlib.sha256(canonical.encode()).digest())


####################################################################
# from a JWK to a key


def _read_document(text: str | bytes) -> dict[str, Any] | None:
    try:
        return parse_json_object(as_bytes(text), unique_names=True)
    except (TypeError, ValueError):
        # the caller raises, outside of this block: the original error can hold the whole
        # text, so a private key, and it would stay attached to the new one
        return None


def _decode_member(value: str) -> bytes | None:
    try:
        return urlsafe_b64decode(value.encode("ascii"))
    except ValueError:
        return None  # same as above


def _shown(value: object) -> str:
    return repr(trim_str(value, 32)) if isinstance(value, str) else str(type(value))


def _read_bytes(jwk: Mapping[str, Any], name: str, size: int | None = None) -> bytes:
    value = jwk.get(name)
    if not isinstance(value, str) or not value:
        raise InvalidKeyError(f"JWK member '{name}' must be a text that is not empty")
    data = _decode_member(value)
    if data is None:
        raise InvalidKeyError(f"JWK member '{name}' is not valid Base64url")
    if size is not None and len(data) != size:
        raise InvalidKeyError(f"JWK member '{name}' must be {size} bytes long")
    return data


def _read_integer(jwk: Mapping[str, Any], name: str, size: int | None = None) -> int:
    return int.from_bytes(_read_bytes(jwk, name, size), "big")


def _as_pem(
    jwk: Mapping[str, Any], read: Callable[[Mapping[str, Any], bool], Any]
) -> tuple[bytes | None, bytes | None]:
    """Return the private key and the public key in PEM format, one of them being None.

    So a key from a JWK goes through the same checks as another one.
    """
    is_private = "d" in jwk
    if not is_private and not PRIVATE_MEMBERS.isdisjoint(jwk):
        raise InvalidKeyError("JWK has a part of a private key, but no 'd'")
    try:
        loaded_key = read(jwk, is_private)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise InvalidKeyError(f"JWK is not a correct {jwk['kty']} key") from None
    pem = serialization.Encoding.PEM
    if is_private:
        return loaded_key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ), None
    return None, loaded_key.public_bytes(
        pem, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _read_rsa(
    jwk: Mapping[str, Any], is_private: bool
) -> rsa.RSAPrivateKey | rsa.RSAPublicKey:
    n, e = _read_integer(jwk, "n"), _read_integer(jwk, "e")
    public = rsa.RSAPublicNumbers(e, n)
    if not is_private:
        return public.public_key()

    if "oth" in jwk:
        raise InvalidKeyError("RSA keys with more than two primes are not supported")
    d = _read_integer(jwk, "d")
    if not PRIVATE_MEMBERS.isdisjoint(jwk.keys() - {"d"}):
        p, q, dp, dq, qi = (_read_integer(jwk, name) for name in RSA_PRIME_MEMBERS)
    else:
        # with a wrong number, cryptography can look for the primes for a long time
        if n < 3 or d >= n or pow(pow(2, e, n), d, n) != 2:
            raise InvalidKeyError("JWK public key does not match its private key")
        if pow(2, n - 1, n) == 1 or isqrt(n) ** 2 == n:
            raise InvalidKeyError("JWK modulus is not the product of two primes")
        p, q = rsa.rsa_recover_prime_factors(n, e, d)
        dp, dq = rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q)
        qi = rsa.rsa_crt_iqmp(p, q)
    return rsa.RSAPrivateNumbers(p, q, d, dp, dq, qi, public).private_key()


def _read_curve(jwk: Mapping[str, Any], supported: Mapping[str, Any]) -> Any:
    curve = jwk.get("crv")
    if not isinstance(curve, str) or curve not in supported:
        raise InvalidKeyError(f"JWK has an unsupported curve 'crv': {_shown(curve)}")
    return supported[curve]


def _read_ec(
    jwk: Mapping[str, Any], is_private: bool
) -> ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey:
    curve, size = _read_curve(jwk, EC_CURVES)
    x, y = _read_integer(jwk, "x", size), _read_integer(jwk, "y", size)
    public = ec.EllipticCurvePublicNumbers(x, y, curve)
    if not is_private:
        return public.public_key()
    d = _read_integer(jwk, "d", size)
    return ec.EllipticCurvePrivateNumbers(d, public).private_key()


def _read_okp(jwk: Mapping[str, Any], is_private: bool) -> Any:
    size, private_key, public_key = _read_curve(
        jwk,
        {
            "Ed25519": (32, ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey),
            "Ed448": (57, ed448.Ed448PrivateKey, ed448.Ed448PublicKey),
        },
    )
    x = _read_bytes(jwk, "x", size)
    if not is_private:
        return public_key.from_public_bytes(x)
    loaded_key = private_key.from_private_bytes(_read_bytes(jwk, "d", size))
    if _raw(loaded_key.public_key()) != x:
        raise InvalidKeyError("JWK public key does not match its private key")
    return loaded_key


####################################################################
# from a key to a JWK


def _encode(data: bytes) -> str:
    return urlsafe_b64encode(data).decode("ascii")


def _encode_integer(value: int) -> str:
    return _encode(encode_integer(value, value.bit_length()))


def _raw(public_key: ed25519.Ed25519PublicKey | ed448.Ed448PublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _public_members(key: Key) -> dict[str, Any]:
    """Return the members that make the key, the only ones used for its thumbprint."""
    if isinstance(key, RSAKey):
        rsa_numbers = key._get_or_derive_public_key().public_numbers()
        return {
            "kty": "RSA",
            "n": _encode_integer(rsa_numbers.n),
            "e": _encode_integer(rsa_numbers.e),
        }
    if isinstance(key, ECKey):
        ec_numbers = key._get_or_derive_public_key().public_numbers()
        for name, (curve, size) in EC_CURVES.items():
            if curve.name == ec_numbers.curve.name:
                return {
                    "kty": "EC",
                    "crv": name,
                    "x": _encode(ec_numbers.x.to_bytes(size, "big")),
                    "y": _encode(ec_numbers.y.to_bytes(size, "big")),
                }
        raise InvalidKeyError(f"Curve {ec_numbers.curve.name} is not supported")
    if isinstance(key, OKPKey):
        public_key = key._get_or_derive_public_key()
        is_ed25519 = isinstance(public_key, ed25519.Ed25519PublicKey)
        return {
            "kty": "OKP",
            "crv": "Ed25519" if is_ed25519 else "Ed448",
            "x": _encode(_raw(public_key)),
        }
    raise InvalidKeyError("An HMAC secret has no public part")


def _private_members(key: Key) -> dict[str, Any]:
    if isinstance(key, OctKey):
        return {"kty": "oct", "k": _encode(key.private_key)}

    members = _public_members(key)
    if isinstance(key, RSAKey):
        rsa_numbers = key._get_private_key().private_numbers()
        members["d"] = _encode_integer(rsa_numbers.d)
        members["p"] = _encode_integer(rsa_numbers.p)
        members["q"] = _encode_integer(rsa_numbers.q)
        members["dp"] = _encode_integer(rsa_numbers.dmp1)
        members["dq"] = _encode_integer(rsa_numbers.dmq1)
        members["qi"] = _encode_integer(rsa_numbers.iqmp)
    elif isinstance(key, ECKey):
        ec_numbers = key._get_private_key().private_numbers()
        _, size = EC_CURVES[members["crv"]]
        members["d"] = _encode(ec_numbers.private_value.to_bytes(size, "big"))
    else:
        assert isinstance(key, OKPKey)
        members["d"] = _encode(
            key._get_private_key().private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        )
    return members
