"""Optional HTTP entry point enabling ChatGPT OAuth without changing stdio."""
from __future__ import annotations

import logging
import os

import uvicorn

from .cli import _is_loopback_host
from .config import load_settings
from .http_auth import BearerAuthMiddleware
from .oauth_bridge import PatreonChatGPTOAuth
from .server import create_server


def main() -> None:
    settings = load_settings().require_auth()
    if not settings.http_bearer_token:
        raise RuntimeError("PATREON_HTTP_BEARER_TOKEN must be configured")
    base = os.environ.get("PATREON_MCP_PUBLIC_BASE", "").rstrip("/")
    if not base:
        raise RuntimeError("PATREON_MCP_PUBLIC_BASE is required (HTTPS origin)")
    mcp = create_server(settings)
    inner = mcp.streamable_http_app(host="0.0.0.0")
    protected = BearerAuthMiddleware(inner, settings.http_bearer_token)
    app = PatreonChatGPTOAuth(
        protected, bearer_token=settings.http_bearer_token, public_base=base
    )
    port = int(os.environ.get("PORT", "8000"))
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")


if __name__ == "__main__":
    main()
