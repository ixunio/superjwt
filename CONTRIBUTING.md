# Contributing to SuperJWT

Thank you for your help! Questions, ideas and bug reports are welcome in the [issues](https://github.com/ixunio/superjwt/issues).

**A security issue must not be public**: follow [SECURITY.md](https://github.com/ixunio/superjwt/blob/main/SECURITY.md) instead.

For a new feature or a change of behavior, please open an issue before you write the code.

## Set Up

You need Python 3.11 or newer, and `pip` 25.1 or newer.

```bash
git clone https://github.com/ixunio/superjwt.git
cd superjwt
python -m venv .venv
source .venv/bin/activate
pip install -e . --group dev
```

## Check Your Changes

These are the checks of the CI:

```bash
ruff format .    # format the code
ruff check .     # find mistakes
mypy             # check the types, with two tools
pyright
pytest           # run the tests, and show the lines that they do not run
```

The CI also tests the [examples](https://github.com/ixunio/superjwt/tree/main/examples) of the documentation with each framework. If you change one of them:

```bash
pip install --group examples
pytest examples
```

To see the documentation while you write it:

```bash
pip install --group docs
mkdocs serve
```

## Where Things Are

| Module | What it does |
| --- | --- |
| `jwt.py` | `encode()`, `decode()` and `inspect()`: the claims |
| `jws.py` | The compact form of a token: headers, payload and signature |
| `models.py` | `JWTClaims` and `JOSEHeader`, the checks of dates and critical headers |
| `validations.py` | Which model validates, with which settings |
| `algorithms.py` | How each algorithm signs and verifies |
| `keys.py` | The keys, and the refusal of the weak ones |
| `key_formats.py` | What a key looks like, to refuse a public key as an HMAC secret |
| `jwk.py`, `keyset.py` | Keys in JSON, and sets of keys |
| `remote_keys.py` | The download and the renewal of published keys |
| `exceptions.py` | The errors |

## Rules of the Code

This library decides who can enter somewhere, so:

- Nothing is read from the payload before the signature is verified.
- A token never chooses how it is checked: not its algorithm, nor a key, nor the time. It only names a key that the caller already trusts.
- Nothing is ignored in silence. What cannot be checked is refused, with an error that says what to change.
- The text of an error never contains a key, or the value of a claim.
- A malformed token raises an `InvalidTokenError`, whatever it contains.
- A fix comes with a test that fails without it, and the tests run every line of the package.

## Pull Requests

- Start from `main`, and keep one subject per pull request.
- Add a line under `## Unreleased` in `CHANGELOG.md` when users will see a difference.
- Update the documentation in `docs/`. Its examples must run.
