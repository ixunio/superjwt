import os
from collections.abc import Iterator
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

import pytest
from superjwt import ECKey, RemoteKeySet

from provider import AUDIENCE, ISSUER, Provider, make_key
from servers import Client, serve


provider_key = make_key()
the_provider = Provider(provider_key)
secret_key = token_hex(32)

# the examples read their settings when they are imported
with TemporaryDirectory() as folder:
    signing_key_file = Path(folder, "signing-key.pem")
    signing_key_file.write_bytes(ECKey.generate("P-384").export_private_key_pem())
    former_key_file = Path(folder, "former-key.pem")
    former_key_file.write_bytes(ECKey.generate("P-384").export_public_key_pem())
    os.environ.update(
        SECRET_KEY=secret_key,
        JWT_SECRET_KEY=secret_key,
        AUTH_ISSUER=ISSUER,
        AUTH_AUDIENCE=AUDIENCE,
        AUTH_JWKS_URL="https://login.example.com/keys.json",  # see provider()
        AUTH_ALGORITHMS="RS256 ES384",
        SIGNING_KEY_FILE=str(signing_key_file),
        OTHER_PUBLIC_KEY_FILES=str(former_key_file),
        DJANGO_SETTINGS_MODULE="django_settings",
    )
    import access_tokens
    import sign_tokens  # noqa: F401


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> Provider:
    """A provider that works, and an application that has not downloaded its keys."""
    the_provider.reset()
    algorithms = access_tokens.ALGORITHMS
    keys = RemoteKeySet(the_provider.url, algorithms, allow_http=True)
    monkeypatch.setattr(access_tokens, "provider_keys", keys)
    return the_provider


@pytest.fixture(scope="module")
def client(request: pytest.FixtureRequest) -> Iterator[Client]:
    """A client of the example that the test names."""
    with serve(request.param) as client:
        yield client
