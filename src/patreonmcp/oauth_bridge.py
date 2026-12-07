"""Single-owner OAuth 2.1 / PKCE bridge for a bearer-protected MCP endpoint.

Restricted to ChatGPT redirect URLs. Does not read Patreon credentials; it
uses the already configured MCP bearer secret as the owner's login credential.
Protect this service with TLS and rotate the bearer secret if compromised.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit, parse_qs

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

SCOPE = "patreon:creator"
MAX_PARAM = 4096
PKCE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
CHATGPT_CALLBACK = re.compile(r"^/connector/oauth/[A-Za-z0-9_-]+$")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _json(data: dict) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def _allow_redirect(uri: str) -> bool:
    try:
        p = urlsplit(uri)
    except ValueError:
        return False
    return (p.scheme == "https" and p.netloc == "chatgpt.com" and not p.query
            and not p.fragment and (p.path == "/connector_platform_oauth_redirect"
                                    or bool(CHATGPT_CALLBACK.fullmatch(p.path))))


@dataclass
class _Code:
    client_id: str
    redirect_uri: str
    challenge: str
    resource: str
    expiry: float


class PatreonChatGPTOAuth:
    """Starlette OAuth endpoints and ASGI verification in front of an existing MCP app.

    This is a deliberately single-owner connector, not a general multi-user IdP.
    The existing static bearer token remains valid for legacy clients.
    """

    def __init__(self, app: Any, *, bearer_token: str, public_base: str) -> None:
        if len(bearer_token) < 16:
            raise ValueError("OAuth mode needs a bearer token of at least 16 characters")
        p = urlsplit(public_base)
        if p.scheme != "https" or not p.hostname or p.username or p.password or p.path not in ("", "/"):
            raise ValueError("OAuth public base must be an HTTPS origin")
        self.app = app
        self.base = public_base.rstrip("/")
        self.resource = self.base + "/mcp"
        self.bearer = bearer_token
        self.signing = hashlib.sha256(b"patreon-chatgpt-oauth-v1:\x00" + bearer_token.encode()).digest()
        self.codes: dict[str, _Code] = {}
        self.router = Starlette(routes=[
            Route("/.well-known/oauth-protected-resource", self.protected_metadata),
            Route("/.well-known/oauth-protected-resource/mcp", self.protected_metadata),
            Route("/.well-known/oauth-authorization-server", self.server_metadata),
            Route("/.well-known/oauth-authorization-server/mcp", self.server_metadata),
            Route("/register", self.register, methods=["POST"]),
            Route("/authorize", self.authorize_get, methods=["GET"]),
            Route("/authorize", self.authorize_post, methods=["POST"]),
            Route("/token", self.token, methods=["POST"]),
        ])
        self.public_paths = {getattr(r, "path", "") for r in self.router.routes}

    def _sign(self, payload: dict) -> str:
        body = _b64(_json(payload).encode())
        digest = _b64(hmac.new(self.signing, body.encode(), hashlib.sha256).digest())
        return body + "." + digest

    def _verify(self, token: str) -> dict | None:
        if len(token) > 8192 or "." not in token:
            return None
        try:
            body, signature = token.rsplit(".", 1)
            check = _b64(hmac.new(self.signing, body.encode(), hashlib.sha256).digest())
            if not hmac.compare_digest(check, signature):
                return None
            data = json.loads(_unb64(body))
            return data if isinstance(data, dict) else None
        except (ValueError, UnicodeError, TypeError):
            return None

    def _client_redirects(self, client: str) -> list[str] | None:
        if not client.startswith("pc_"):
            return None
        data = self._verify(client[3:])
        if not data or data.get("v") != 1:
            return None
        uris = data.get("redirect_uris")
        if not isinstance(uris, list) or not (1 <= len(uris) <= 8):
            return None
        if not all(isinstance(u, str) and _allow_redirect(u) for u in uris):
            return None
        return uris

    def _issue(self, typ: str, client: str, expires: int) -> str:
        return self._sign({"v": 1, "typ": typ, "sub": "owner", "client_id": client,
                           "iss": self.base, "aud": self.resource, "scope": SCOPE,
                           "iat": int(time.time()), "exp": int(time.time()) + expires,
                           "jti": secrets.token_urlsafe(16)})

    def _valid_token(self, token: str, typ: str) -> dict | None:
        data = self._verify(token)
        if not data or data.get("typ") != typ or data.get("v") != 1:
            return None
        if data.get("iss") != self.base or data.get("aud") != self.resource or data.get("scope") != SCOPE:
            return None
        if not isinstance(data.get("exp"), int) or data["exp"] <= time.time():
            return None
        if not isinstance(data.get("iat"), int) or data["iat"] > time.time() + 30:
            return None
        if not self._client_redirects(str(data.get("client_id", ""))):
            return None
        return data

    async def protected_metadata(self, request: Request) -> Response:
        return JSONResponse({"resource": self.resource,
                             "authorization_servers": [self.base], "scopes_supported": [SCOPE]})

    async def server_metadata(self, request: Request) -> Response:
        return JSONResponse({"issuer": self.base, "authorization_endpoint": self.base + "/authorize",
                             "token_endpoint": self.base + "/token",
                             "registration_endpoint": self.base + "/register",
                             "response_types_supported": ["code"],
                             "grant_types_supported": ["authorization_code", "refresh_token"],
                             "code_challenge_methods_supported": ["S256"],
                             "token_endpoint_auth_methods_supported": ["none"],
                             "scopes_supported": [SCOPE], "client_id_metadata_document_supported": False})

    async def register(self, request: Request) -> Response:
        try:
            data = await request.json()
            uris = data.get("redirect_uris")
            if not isinstance(uris, list) or not (1 <= len(uris) <= 8):
                raise ValueError("invalid redirect_uris")
            if not all(isinstance(u, str) and len(u) <= 500 and _allow_redirect(u) for u in uris):
                raise ValueError("only ChatGPT OAuth redirect URIs are allowed")
            if data.get("token_endpoint_auth_method", "none") != "none":
                raise ValueError("only PKCE public clients supported")
            client = "pc_" + self._sign({"v": 1, "redirect_uris": uris})
            return JSONResponse({"client_id": client, "redirect_uris": uris,
                                 "token_endpoint_auth_method": "none",
                                 "grant_types": ["authorization_code", "refresh_token"],
                                 "response_types": ["code"]}, status_code=201)
        except (ValueError, TypeError, AttributeError):
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)

    def _authorize_params(self, values: Any) -> dict | None:
        client = str(values.get("client_id", ""))
        redirect = str(values.get("redirect_uri", ""))
        challenge = str(values.get("code_challenge", ""))
        method = str(values.get("code_challenge_method", ""))
        if not self._client_redirects(client) or redirect not in self._client_redirects(client):
            return None
        if method != "S256" or not PKCE_RE.fullmatch(challenge):
            return None
        if values.get("response_type") != "code":
            return None
        scope = str(values.get("scope", SCOPE))
        if scope.strip() not in (SCOPE, ""):
            return None
        resource = str(values.get("resource", self.resource))
        if resource != self.resource:
            return None
        state = str(values.get("state", ""))
        if not state or len(state) > MAX_PARAM:
            return None
        return {"client_id": client, "redirect_uri": redirect, "code_challenge": challenge,
                "resource": resource, "state": state, "response_type": "code",
                "code_challenge_method": "S256", "scope": SCOPE,
                "exp": int(time.time()) + 300}

    async def authorize_get(self, request: Request) -> Response:
        params = self._authorize_params(request.query_params)
        if not params:
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        payload = self._sign(params)
        return HTMLResponse(
            '<!doctype html><html lang="en"><head><meta name="viewport" content="width=device-width">'
            '<title>Authorize Patreon MCP</title></head><body style="max-width:34rem;margin:3rem auto;'
            'font:17px system-ui;padding:1rem"><h1>Connect Patreon MCP to ChatGPT</h1>'
            '<p>Authorize ChatGPT to read your Patreon creator information and create or publish posts. '
            'Only continue if you initiated this connection.</p>'
            '<form action="/authorize" method="post"><input type="hidden" name="payload" value="'
            + html.escape(payload, quote=True) + '"><label for="secret">Your Railway MCP bearer token</label>'
            '<p><input type="password" id="secret" name="secret" required autocomplete="off" '
            'style="width:100%"></p><button type="submit">Authorize ChatGPT</button></form>'
            '<p><small>Enter the token directly into this HTTPS page. Never paste it into chat.</small></p>'
            '</body></html>', headers={"Cache-Control": "no-store", "Content-Security-Policy":
                                     "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'"})

    async def authorize_post(self, request: Request) -> Response:
        if int(request.headers.get("content-length", "0") or "0") > 16000:
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        form = {key: values[0] for key, values in parse_qs((await request.body()).decode("utf-8"),
                   keep_blank_values=True).items()}
        params = self._verify(str(form.get("payload", "")))
        secret = str(form.get("secret", ""))
        if not params or params.get("exp", 0) < time.time() or not self._authorize_params(params):
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        if not hmac.compare_digest(secret.encode(), self.bearer.encode()):
            return HTMLResponse("Incorrect authorization credential.", status_code=403)
        code = secrets.token_urlsafe(32)
        now = time.time()
        if len(self.codes) > 500:
            self.codes = {k: v for k, v in self.codes.items() if v.expiry > now}
        self.codes[code] = _Code(params["client_id"], params["redirect_uri"],
                                 params["code_challenge"], params["resource"], now + 120)
        return RedirectResponse(params["redirect_uri"] + "?" + urlencode({"code": code, "state": params["state"]}),
                                status_code=303, headers={"Cache-Control": "no-store"})

    async def token(self, request: Request) -> Response:
        if int(request.headers.get("content-length", "0") or "0") > 16000:
            return JSONResponse({"error": "invalid_request"}, status_code=400)
        form = {key: values[0] for key, values in parse_qs((await request.body()).decode("utf-8"),
                   keep_blank_values=True).items()}
        client = str(form.get("client_id", ""))
        if not self._client_redirects(client):
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        grant = form.get("grant_type")
        if grant == "authorization_code":
            code = str(form.get("code", ""))
            record = self.codes.pop(code, None)
            verifier = str(form.get("code_verifier", ""))
            redirect = str(form.get("redirect_uri", ""))
            if not record or record.expiry <= time.time() or record.client_id != client or redirect != record.redirect_uri:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if not PKCE_RE.fullmatch(verifier) or not hmac.compare_digest(
                    _b64(hashlib.sha256(verifier.encode()).digest()), record.challenge):
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if str(form.get("resource", self.resource)) != record.resource:
                return JSONResponse({"error": "invalid_target"}, status_code=400)
        elif grant == "refresh_token":
            old = self._valid_token(str(form.get("refresh_token", "")), "refresh")
            if not old or old["client_id"] != client or str(form.get("resource", self.resource)) != self.resource:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
        else:
            return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
        return JSONResponse({"access_token": self._issue("access", client, 3600),
                             "refresh_token": self._issue("refresh", client, 30 * 86400),
                             "token_type": "Bearer", "expires_in": 3600, "scope": SCOPE},
                            headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if path in self.public_paths:
            await self.router(scope, receive, send)
            return
        if path != "/mcp":
            await self.app(scope, receive, send)
            return
        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        expected = b"Bearer " + self.bearer.encode()
        auth_header = headers.get(b"authorization", b"")
        if not hmac.compare_digest(auth_header, expected):
            token = auth_header[len(b"Bearer "):].decode("ascii", errors="replace") if auth_header.startswith(b"Bearer ") else ""
            if not self._valid_token(token, "access"):
                await JSONResponse({"error": "unauthorized"}, status_code=401,
                                   headers={"WWW-Authenticate":
                                            f'Bearer resource_metadata="{self.base}/.well-known/oauth-protected-resource/mcp"'})(scope, receive, send)
                return
            new_scope = dict(scope)
            new_scope["headers"] = [(k, v) for k, v in scope.get("headers", [])
                                    if k.lower() != b"authorization"] + [(b"authorization", expected)]
            scope = new_scope
        await self.app(scope, receive, send)
