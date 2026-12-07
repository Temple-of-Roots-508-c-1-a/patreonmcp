# ChatGPT OAuth bridge for Patreon MCP (opt-in)

This fork includes a **single-owner OAuth 2.1 / PKCE bridge** for connecting the existing Patreon MCP to ChatGPT without exposing the Patreon API or browser-session credentials to ChatGPT.

The existing MCP server and Railway start command are **unchanged** unless you switch the service's start command. This is not Patreon's own OAuth login: it protects the MCP endpoint and delegates authenticated calls to the original bearer-token middleware.

## Railway setup

Prerequisites: your existing `PATREON_HTTP_BEARER_TOKEN` (at least 16 random characters), `PATREON_ACCESS_TOKEN` and `PATREON_SESSION_COOKIE` as configured previously. **Do not send any of these to the chatbot, put them in GitHub, or expose them in logs.**

1. Merge the code, then change the Railway service's start command to:
   
   `/app/.venv/bin/python -m patreonmcp.oauth_entry`
2. Set `PATREON_MCP_PUBLIC_BASE=https://patreon-mcp-production.up.railway.app` on that same Railway service.
3. Deploy; check the public GET `/.well-known/oauth-authorization-server` returns JSON, and an unauthenticated `/mcp` yields 401 with a protected-resource metadata link.
4. In ChatGPT, add custom MCP URL `https://patreon-mcp-production.up.railway.app/mcp` using **OAuth**, select dynamic client registration if needed, and authorize via the hosted login page.
5. Enter the existing `PATREON_HTTP_BEARER_TOKEN` **only in the HTTPS login form displayed from your Railway domain**, directly from your own Railway variable dashboard. This form does not send the credential to ChatGPT.
6. Review discovered tool permissions. Call `get_identity` and create a private **draft** first. Review its title, content, visibility and Patreon campaign before publishing publicly.

## Design notes

- Only ChatGPT's explicit HTTPS OAuth redirect paths are accepted. Other OAuth clients and redirect origins are rejected.
- Implements DCR, PKCE-S256, short-lived one-use authorization codes, HMAC-signed access tokens (one hour), 30-day refresh tokens, and 401 protected-resource discovery. Legacy static-bearer clients continue working.
- Rotating `PATREON_HTTP_BEARER_TOKEN` revokes all issued OAuth tokens and refresh tokens.
- This is a narrowly scoped **single-owner implementation**, not an externally audited authentication provider. Refresh tokens are time-bounded but not individually revocable, and login-attempt throttling is not provided. For wider team use, replace it with an audited identity provider such as Auth0 or Stytch and enforce individual permissions.
- Session cookies used by Patreon's internal post API may still expire or lose access. Their validity is independent of ChatGPT OAuth.
- Rollback: restore the original Railway start command: `/app/.venv/bin/patreonmcp serve --transport streamable-http --host 0.0.0.0 --port ${PORT:-8000} --allow-remote-http` and redeploy.

## Test

`uv run pytest tests/test_chatgpt_oauth.py`
