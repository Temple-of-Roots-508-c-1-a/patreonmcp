"""OAuth verifier tests without real credentials or network access."""

import time

import httpx2
import pytest

from patreonmcp.config import ConfigError
from patreonmcp.oauth_resource import oauth_options


@pytest.fixture
def oauth_env(monkeypatch):
    values = {
        "ENABLED": "1",
        "ISSUER": "https://auth.example.com",
        "RESOURCE": "https://mcp.example.com/mcp",
        "INTROSPECTION_URL": "https://auth.example.com/introspect",
        "CLIENT_ID": "introspection-client",
        "CLIENT_SECRET": "test-only-secret",
        "OWNER_SUB": "owner",
    }
    for name, value in values.items():
        monkeypatch.setenv("PATREON_MCP_OAUTH_" + name, value)


def test_disabled(monkeypatch):
    monkeypatch.delenv("PATREON_MCP_OAUTH_ENABLED", raising=False)
    assert oauth_options() is None


def test_incomplete(oauth_env, monkeypatch):
    monkeypatch.delenv("PATREON_MCP_OAUTH_OWNER_SUB")
    with pytest.raises(ConfigError):
        oauth_options()


@pytest.mark.parametrize(
    "override, accepted",
    [
        ({}, True),
        ({"sub": "other-user"}, False),
        ({"active": False}, False),
        ({"aud": "https://other.example.com"}, False),
        ({"iss": "https://other.example.com"}, False),
        ({"scope": "read"}, False),
        ({"exp": 1}, False),
        ({"client_id": ""}, False),
    ],
)
async def test_owner_verifier(oauth_env, monkeypatch, override, accepted):
    data = {
        "active": True,
        "sub": "owner",
        "iss": "https://auth.example.com",
        "aud": "https://mcp.example.com/mcp",
        "scope": "patreon:manage",
        "exp": int(time.time()) + 300,
        "client_id": "chat-client",
    }
    data.update(override)
    transport = httpx2.MockTransport(lambda req: httpx2.Response(200, json=data))
    original = httpx2.AsyncClient
    monkeypatch.setattr(
        httpx2, "AsyncClient", lambda **kw: original(transport=transport, **kw)
    )
    options = oauth_options()
    result = await options["token_verifier"].verify_token("test-token")
    assert (result is not None) is accepted
