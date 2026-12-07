"""Optional OAuth resource server for a dedicated single-owner MCP instance."""

from __future__ import annotations

import os
import time
from urllib.parse import urlsplit

from .config import ConfigError


def _https(value: str) -> str:
    parts = urlsplit(value)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
    ):
        raise ConfigError("OAuth endpoints must be canonical HTTPS URLs.")
    return value


def oauth_options() -> dict | None:
    """Use a configured RFC 7662 provider; never fall back on invalid OAuth config."""
    if os.environ.get("PATREON_MCP_OAUTH_ENABLED") != "1":
        return None

    import httpx2
    from mcp.server.auth.provider import AccessToken
    from mcp.server.auth.settings import AuthSettings
    from pydantic import AnyHttpUrl

    names = (
        "ISSUER", "RESOURCE", "INTROSPECTION_URL", "CLIENT_ID",
        "CLIENT_SECRET", "OWNER_SUB",
    )
    values = {name: os.environ.get("PATREON_MCP_OAUTH_" + name, "") for name in names}
    if not all(values.values()):
        raise ConfigError("Incomplete MCP OAuth configuration; refusing to start.")
    issuer = _https(values["ISSUER"])
    resource = _https(values["RESOURCE"])
    endpoint = _https(values["INTROSPECTION_URL"])
    required_scope = "patreon:manage"

    class OwnerVerifier:
        async def verify_token(self, token: str) -> AccessToken | None:
            if not token or len(token) > 16384:
                return None
            try:
                async with httpx2.AsyncClient(timeout=5, follow_redirects=False) as client:
                    response = await client.post(
                        endpoint,
                        data={"token": token, "token_type_hint": "access_token"},
                        auth=(values["CLIENT_ID"], values["CLIENT_SECRET"]),
                        headers={"Accept": "application/json"},
                    )
                    if response.status_code != 200:
                        return None
                    data = response.json()
            except (httpx2.HTTPError, ValueError):
                return None
            if not isinstance(data, dict) or data.get("active") is not True:
                return None
            if data.get("iss") != issuer or data.get("sub") != values["OWNER_SUB"]:
                return None
            aud = data.get("aud")
            if aud != resource and not (isinstance(aud, list) and resource in aud):
                return None
            exp = data.get("exp")
            if type(exp) is not int or exp <= time.time():
                return None
            scope = data.get("scope")
            client_id = data.get("client_id")
            if not isinstance(scope, str) or required_scope not in scope.split():
                return None
            if not isinstance(client_id, str) or not client_id:
                return None
            return AccessToken(
                token=token,
                client_id=client_id,
                scopes=scope.split(),
                expires_at=exp,
                resource=resource,
                subject=values["OWNER_SUB"],
                claims={"iss": issuer},
            )

    return {
        "token_verifier": OwnerVerifier(),
        "auth": AuthSettings(
            issuer_url=AnyHttpUrl(issuer),
            resource_server_url=AnyHttpUrl(resource),
            required_scopes=[required_scope],
            validate_token_resource=True,
        ),
    }
