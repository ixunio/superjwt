"""How the format of a key is recognized. What it protects is in test_hmac_secret_guard.py."""

import pytest

from superjwt.key_formats import is_pem_format, is_ssh_key


PEM = (
    b"-----BEGIN PUBLIC KEY-----\n"
    b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n"
    b"-----END PUBLIC KEY-----\n"
)


@pytest.mark.parametrize(
    "pem",
    [
        pytest.param(PEM, id="usual"),
        pytest.param(PEM.replace(b"-----END", b"\t-----END"), id="tab-before-end"),
        pytest.param(PEM.replace(b"\n", b"\r"), id="cr-only"),
        pytest.param(PEM.replace(b"\n", b""), id="single-line"),
        pytest.param(PEM.replace(b"\n", b"\r\n"), id="crlf"),
        pytest.param(PEM.replace(b"\n", b"\\n"), id="escaped-line-ends"),
        pytest.param(b"  " + PEM.replace(b"\n", b"\n  "), id="indented"),
        pytest.param(b"Key of the staging service\n" + PEM, id="after-other-text"),
        pytest.param(b"-----BEGIN PUBLIC KEY-----" + PEM, id="later-pem-block"),
        pytest.param(b"-----END CERTIFICATE" + PEM, id="overlapping-end-marker"),
        # these ones cannot be loaded, but they are not secrets either
        pytest.param(PEM.partition(b"-----END")[0], id="without-end"),
        pytest.param(PEM.replace(b"END PUBLIC", b"END PRIVATE"), id="other-end"),
        pytest.param(b"-----BEGIN PUBLIC KEY-----", id="begin-only"),
        pytest.param(b"---- BEGIN SSH2 PUBLIC KEY ----\nAAAA\n", id="ssh2"),
    ],
)
def test_pem_in_every_layout(pem: bytes):
    """One layout that is missed is a public key accepted as an HMAC secret, as in PyJWT
    (GHSA-ffc3-869f-jxw9)."""
    assert is_pem_format(pem)


@pytest.mark.parametrize(
    "text",
    [
        b"",
        b"not a pem",
        b"-----END PUBLIC KEY-----",
        b"----- BEGIN -----",
        b"BEGIN PUBLIC KEY",
        b"-----BEGIN\nPUBLIC KEY-----",
    ],
)
def test_text_that_is_not_pem(text: bytes):
    assert not is_pem_format(text)


def test_ssh_key():
    assert is_ssh_key(b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...")
    assert is_ssh_key(b"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAA...")
    assert not is_ssh_key(b"not-ssh-key")
