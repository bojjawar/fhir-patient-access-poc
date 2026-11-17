"""Phase 5: member sign-in through Cognito (LOGIN_MODE=cognito), against a fake Cognito and HAPI."""
import base64
import json
import re
import secrets
import time
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from app.auth import pkce_challenge
from app.config import Settings
from app.main import create_app

HAPI = "http://hapi:8080/fhir"
IDP = "https://idp.example"                              # the Cognito hosted sign-in domain
ISSUER = "https://cognito-idp.example/pool1"             # the Cognito user pool (id_token issuer)
CLIENT_ID, CLIENT_SECRET = "gateway-at-cognito", "cognito-secret"
REDIRECT = "http://localhost:8501/callback"
CALLBACK = "http://testserver/auth/cognito/callback"

IDP_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
IDP_JWK = {**json.loads(RSAAlgorithm.to_jwk(IDP_KEY.public_key())), "kid": "idp-1", "alg": "RS256", "use": "sig"}
P1 = {"resourceType": "Patient", "id": "p1", "name": [{"given": ["Ann"], "family": "Lee"}]}


def id_token(nonce, patient="p1", key=IDP_KEY, kid="idp-1", **overrides):
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "cognito-user-123", "token_use": "id", "nonce": nonce,
              "iat": now, "exp": now + 300, "custom:fhir_patient": patient}
    claims.update(overrides)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, algorithm="RS256", headers={"kid": kid})


class FakeCognitoAndHapi:
    def __init__(self):
        self.calls, self.id_token, self.challenge = [], None, None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        url = request.url
        if url.host == "idp.example" and url.path == "/oauth2/token":
            form = parse_qs(request.content.decode())
            basic = "Basic " + base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
            ok = (request.headers.get("authorization") == basic and form.get("grant_type") == ["authorization_code"]
                  and form.get("code") == ["good-code"] and form.get("redirect_uri") == [CALLBACK]
                  and pkce_challenge(form.get("code_verifier", [""])[0]) == self.challenge)
            if not ok:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json={"id_token": self.id_token, "access_token": "x", "token_type": "Bearer"})
        if url.host == "cognito-idp.example" and url.path == "/pool1/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [IDP_JWK]})
        if url.path == "/fhir/Patient/p1":
            return httpx.Response(200, json=P1)
        return httpx.Response(404, json={"resourceType": "OperationOutcome", "issue": []})


def _settings(tmp_path, **overrides):
    values = dict(public_base_url="http://testserver", hapi_base_url=HAPI, key_path=str(tmp_path / "key.pem"),
                  audit_path=str(tmp_path / "audit.jsonl"), login_mode="cognito", cognito_domain=IDP,
                  cognito_issuer=ISSUER, cognito_client_id=CLIENT_ID, cognito_client_secret=CLIENT_SECRET)
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def env(tmp_path):
    fake = FakeCognitoAndHapi()
    with TestClient(create_app(_settings(tmp_path), transport=httpx.MockTransport(fake))) as client:
        yield client, fake, tmp_path / "audit.jsonl"


VERIFIER = secrets.token_urlsafe(48)
SMART = {"response_type": "code", "client_id": "member-app", "redirect_uri": REDIRECT,
         "scope": "launch/patient openid fhirUser patient/*.read", "state": "xyz", "aud": "http://testserver/fhir",
         "code_challenge": pkce_challenge(VERIFIER), "code_challenge_method": "S256"}


def start(client):
    """App sends the member to the gateway; the gateway sends them on to Cognito."""
    r = client.get("/auth/authorize", params=SMART, follow_redirects=False)
    assert r.status_code == 302, r.text
    location = urlparse(r.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == f"{IDP}/oauth2/authorize"
    return {k: v[0] for k, v in parse_qs(location.query).items()}


def finish(client, fake, q, token=None, code="good-code"):
    """Cognito sends the member back to the gateway with a code."""
    fake.challenge = q["code_challenge"]
    fake.id_token = id_token(q["nonce"]) if token is None else token
    return client.get("/auth/cognito/callback", params={"code": code, "state": q["state"]}, follow_redirects=False)


def consent_id(page_text):
    return re.search(r'name="consent_id" value="([^"]+)"', page_text).group(1)


def _audit(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---------------------------------------------------------------- the happy path

def test_cognito_sign_in_then_smart_flow(env):
    client, fake, audit_path = env
    q = start(client)
    assert q["client_id"] == CLIENT_ID and q["redirect_uri"] == CALLBACK and q["scope"] == "openid"
    assert q["code_challenge_method"] == "S256" and q["nonce"] and q["state"]

    page = finish(client, fake, q)
    assert page.status_code == 200 and "Signed in as <b>Ann Lee</b>" in page.text
    assert "patient/*.read" in page.text

    r = client.post("/auth/consent", data={"consent_id": consent_id(page.text), "decision": "approve"},
                    follow_redirects=False)
    assert r.status_code == 302
    back = parse_qs(urlparse(r.headers["location"]).query)
    assert r.headers["location"].startswith(REDIRECT) and back["state"] == ["xyz"]

    # From here it is the ordinary SMART flow: code + PKCE -> token for member p1.
    tok = client.post("/auth/token", data={"grant_type": "authorization_code", "code": back["code"][0],
                                           "redirect_uri": REDIRECT, "client_id": "member-app",
                                           "code_verifier": VERIFIER}).json()
    assert tok["patient"] == "p1"
    assert client.get("/fhir/Patient/p1", headers={"Authorization": f"Bearer {tok['access_token']}"}).status_code == 200

    events = [e for e in _audit(audit_path) if e["event"] in ("login_success", "authorize")]
    assert events[0]["patient"] == "p1" and events[0]["idp_subject"] == "cognito-user-123"
    assert events[1]["login"] == "cognito"


def test_deny_and_single_use(env):
    client, fake, _ = env
    q = start(client)
    page = finish(client, fake, q)
    cid = consent_id(page.text)
    r = client.post("/auth/consent", data={"consent_id": cid, "decision": "deny"}, follow_redirects=False)
    assert "error=access_denied" in r.headers["location"]
    # The consent screen and the sign-in state are both single use.
    assert client.post("/auth/consent", data={"consent_id": cid, "decision": "approve"}).status_code == 400
    assert client.get("/auth/cognito/callback", params={"code": "good-code", "state": q["state"]}).status_code == 400


# ---------------------------------------------------------------- what must be refused

def test_demo_password_is_switched_off(env):
    client, _, audit_path = env
    r = client.post("/auth/authorize", data={**SMART, "member": "p1", "password": "demo", "decision": "approve"},
                    follow_redirects=False)
    assert r.status_code == 404 and "location" not in r.headers
    assert _audit(audit_path)[-1]["reason"] == "demo password sign-in is disabled"


@pytest.mark.parametrize("why,make", [
    ("wrong nonce", lambda q: id_token("another-nonce")),
    ("for another client", lambda q: id_token(q["nonce"], aud="someone-else")),
    ("from another issuer", lambda q: id_token(q["nonce"], iss="https://evil.example/pool")),
    ("expired", lambda q: id_token(q["nonce"], exp=int(time.time()) - 10)),
    ("an access token, not an id token", lambda q: id_token(q["nonce"], token_use="access")),
    ("forged with another key", lambda q: id_token(q["nonce"], key=OTHER_KEY)),
    ("signed with an unknown key id", lambda q: id_token(q["nonce"], kid="idp-9")),
    ("account not linked to a member", lambda q: id_token(q["nonce"], patient=None)),
    ("linked to a record that doesn't exist", lambda q: id_token(q["nonce"], patient="p9")),
    ("linked to a malformed id", lambda q: id_token(q["nonce"], patient="p1/../p2")),
    ("not a JWT", lambda q: "garbage"),
])
def test_bad_id_tokens_are_refused(env, why, make):
    client, fake, audit_path = env
    q = start(client)
    r = finish(client, fake, q, token=make(q))
    assert r.status_code == 400 and "consent_id" not in r.text, why
    assert _audit(audit_path)[-1]["event"] == "login_failed"


def test_sign_in_state_is_protected(env):
    client, fake, audit_path = env
    # A code Cognito won't exchange.
    assert finish(client, fake, start(client), code="bad-code").status_code == 400
    # A state we never issued.
    assert client.get("/auth/cognito/callback", params={"code": "good-code", "state": "made-up"}).status_code == 400
    # Finished in a different browser (no binding cookie): refused, even with a perfect id_token.
    q = start(client)
    client.cookies.clear()
    assert finish(client, fake, q).status_code == 400
    assert _audit(audit_path)[-1]["reason"] == "sign-in was finished in a different browser"
    # Too late: the sign-in expired.
    q = start(client)
    client.app.state.store.logins[q["state"]]["exp"] = 0
    assert finish(client, fake, q).status_code == 400
    # The member cancelled at Cognito: the app is told, with its own state.
    q = start(client)
    r = client.get("/auth/cognito/callback", params={"error": "access_denied", "state": q["state"]},
                   follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith(REDIRECT) and "error=access_denied" in r.headers["location"]


def test_consent_needs_the_same_browser(env):
    client, fake, _ = env
    page = finish(client, fake, start(client))
    cid = consent_id(page.text)
    client.cookies.clear()
    r = client.post("/auth/consent", data={"consent_id": cid, "decision": "approve"}, follow_redirects=False)
    assert r.status_code == 400 and "location" not in r.headers


def test_cognito_endpoints_are_off_in_demo_mode(tmp_path):
    settings = Settings(public_base_url="http://testserver", hapi_base_url=HAPI, key_path=str(tmp_path / "k.pem"),
                        audit_path=str(tmp_path / "a.jsonl"))
    with TestClient(create_app(settings, transport=httpx.MockTransport(FakeCognitoAndHapi()))) as client:
        assert client.get("/auth/cognito/callback", params={"code": "x", "state": "y"}).status_code == 404
        assert client.post("/auth/consent", data={"consent_id": "x"}).status_code == 404


# ---------------------------------------------------------------- configuration

def test_settings_fail_closed(tmp_path):
    with pytest.raises(ValueError):
        _settings(tmp_path, login_mode="password")
    for missing in ("cognito_domain", "cognito_issuer", "cognito_client_id", "cognito_client_secret"):
        with pytest.raises(ValueError):
            _settings(tmp_path, **{missing: ""})


def test_signing_key_from_secret(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption()).decode()
    app = create_app(_settings(tmp_path, signing_key_pem=pem), transport=httpx.MockTransport(FakeCognitoAndHapi()))
    assert app.state.signer.jwk["n"] == json.loads(RSAAlgorithm.to_jwk(key.public_key()))["n"]
    assert not (tmp_path / "key.pem").exists()          # nothing written to disk
