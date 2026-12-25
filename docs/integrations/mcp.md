An [MCP](https://modelcontextprotocol.io) server gives tools to AI applications. Over HTTP, its [authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization) uses the access tokens of an identity provider. This example needs version 2 of the official Python SDK:

```bash
pip install superjwt "mcp>=2" uvicorn
```

## Production

Copy [`access_tokens.py`](production.md#verify-the-tokens-of-a-provider) next to this file, with its settings. `AUTH_AUDIENCE` must be the public address of your server, such as `https://api.example.com/mcp`: it is what the client asks a token for.

```python title="mcp_production.py"
--8<-- "mcp_production.py"
```

```bash
uvicorn mcp_production:app --port 8000
```

- The SDK reads the header, writes the `401` and `403` answers, and tells the clients where your provider is. SuperJWT verifies the token.
- `get_access_token()` gives the token of the current request to a tool. **Use its `subject`** to choose what the tool can read, and never a user name that the model gives as an argument.
- Do not send this token to another API. It is for your server: ask your provider for another one.
- `RetryLater` answers `503` when the keys of the provider cannot be downloaded, instead of an error that looks like a bug.
