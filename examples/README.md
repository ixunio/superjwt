# Examples

Protect the routes of an application with SuperJWT, in several frameworks. They are explained in the [documentation](https://ixunio.github.io/superjwt/dev/integrations/), which shows these files.

- `<framework>_simple.py`: one application that signs and verifies its own tokens.
- `<framework>_production.py`: an application that verifies the tokens of an identity provider, with `access_tokens.py`.
- `sign_tokens.py`: your own login service, instead of an identity provider.

They use `RemoteKeySet`, which comes after SuperJWT 0.9.0. Before the next release, install SuperJWT from this repository:

```bash
pip install git+https://github.com/ixunio/superjwt
```

## Run the Tests

They start each example with a real server and a small identity provider, on your computer only. From the root of the repository:

```bash
pip install -e . --group examples
pytest examples
MYPYPATH=examples:examples/tests mypy examples
```

## Add an Example

Give it the same routes as the others, and add its name to the list `EXAMPLES` of `tests/test_simple.py` or `tests/test_production.py`: the same tests must pass. Then add its page to `docs/integrations/`.
