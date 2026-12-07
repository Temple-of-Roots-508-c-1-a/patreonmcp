"""OAuth bridge tests, no live Patreon or Railway credentials."""
import hashlib
import re
from urllib.parse import urlsplit, parse_qs

from starlette.testclient import TestClient
from patreonmcp.oauth_bridge import PatreonChatGPTOAuth, _b64, _allow_redirect

SECRET = "a" * 40
BASE = "https://patreon-mcp-production.up.railway.app"


async def dummy(scope, receive, send):
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": b'{"ok":true}'})


def test_oauth_pkce_and_legacy_token():
    app = PatreonChatGPTOAuth(dummy, bearer_token=SECRET, public_base=BASE)
    client = TestClient(app)
    assert not _allow_redirect("https://chatgpt.com.evil.test/connector_platform_oauth_redirect")
    assert client.get("/mcp").status_code == 401
    meta = client.get("/.well-known/oauth-authorization-server").json()
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert client.post("/register", json={"redirect_uris": ["https://evil.com/callback"]}).status_code == 400
    callback = "https://chatgpt.com/connector_platform_oauth_redirect"
    response = client.post("/register", json={"redirect_uris": [callback],
                                                "token_endpoint_auth_method": "none"})
    assert response.status_code == 201
    cid = response.json()["client_id"]
    verifier = "x" * 53
    challenge = _b64(hashlib.sha256(verifier.encode()).digest())
    params = {"client_id": cid, "redirect_uri": callback, "response_type": "code",
              "state": "csrf-state", "code_challenge": challenge, "code_challenge_method": "S256",
              "resource": BASE + "/mcp", "scope": "patreon:creator"}
    page = client.get("/authorize", params=params)
    assert page.status_code == 200
    signed_payload = re.search(r'name="payload" value="([^"]+)', page.text).group(1)
    assert client.post("/authorize", data={"payload": signed_payload, "secret": "wrong"}).status_code == 403
    redirect = client.post("/authorize", data={"payload": signed_payload, "secret": SECRET},
                           follow_redirects=False)
    assert redirect.status_code == 303
    code = parse_qs(urlsplit(redirect.headers["location"]).query)["code"][0]
    assert client.post("/token", data={"grant_type": "authorization_code", "client_id": cid,
        "redirect_uri": callback, "code": code, "code_verifier": "z" * 53,
        "resource": BASE + "/mcp"}).status_code == 400
    redirect2 = client.post("/authorize", data={"payload": signed_payload, "secret": SECRET},
                            follow_redirects=False)
    code2 = parse_qs(urlsplit(redirect2.headers["location"]).query)["code"][0]
    issued = client.post("/token", data={"grant_type": "authorization_code", "client_id": cid,
        "redirect_uri": callback, "code": code2, "code_verifier": verifier, "resource": BASE + "/mcp"})
    assert issued.status_code == 200, issued.text
    assert client.get("/mcp", headers={"Authorization": "Bearer " + issued.json()["access_token"]}).status_code == 200
    assert client.get("/mcp", headers={"Authorization": "Bearer " + SECRET}).status_code == 200
    assert client.get("/mcp", headers={"Authorization": "Bearer invalid"}).status_code == 401
    renewed = client.post("/token", data={"grant_type": "refresh_token", "client_id": cid,
        "refresh_token": issued.json()["refresh_token"], "resource": BASE + "/mcp"})
    assert renewed.status_code == 200, renewed.text
