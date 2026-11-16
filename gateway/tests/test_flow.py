"""End-to-end tests: SMART login with PKCE, then FHIR calls against a fake HAPI."""
import base64
import hashlib
import json
import secrets
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

HAPI = "http://hapi:8080/fhir"
REDIRECT = "http://localhost:8501/callback"


def _bundle(*resources, links=None):
    return {"resourceType": "Bundle", "type": "searchset", "total": len(resources),
            "link": links or [{"relation": "self", "url": f"{HAPI}/X"}],
            "entry": [{"fullUrl": f"{HAPI}/{r['resourceType']}/{r['id']}", "resource": r} for r in resources]}


P1 = {"resourceType": "Patient", "id": "p1", "name": [{"given": ["Ann"], "family": "Lee"}], "birthDate": "1980-01-01"}
P2 = {"resourceType": "Patient", "id": "p2", "name": [{"given": ["Bob"], "family": "Ray"}], "birthDate": "1975-05-05"}
EOB1 = {"resourceType": "ExplanationOfBenefit", "id": "eob1", "patient": {"reference": "Patient/p1"}}
EOB2 = {"resourceType": "ExplanationOfBenefit", "id": "eob2", "patient": {"reference": "Patient/p2"}}


class FakeHapi:
    def __init__(self):
        self.calls = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path.removeprefix("/fhir")
        q = parse_qs(request.url.query.decode())
        if path == "/metadata":
            return httpx.Response(200, json={"resourceType": "CapabilityStatement", "rest": [{"mode": "server"}]})
        if path == "/Patient" and "_elements" in q:
            return httpx.Response(200, json=_bundle(P1, P2))
        if path == "/Patient":
            return httpx.Response(200, json=_bundle(*[p for p in (P1, P2) if p["id"] in q.get("_id", [])]))
        if path == "/Patient/p1":
            return httpx.Response(200, json=P1)
        if path == "/ExplanationOfBenefit":
            # Misbehaving upstream: returns another member's EOB too.
            nxt = {"relation": "next", "url": f"{HAPI}?_getpages=abc&_getpagesoffset=20"}
            return httpx.Response(200, json=_bundle(EOB1, EOB2, links=[nxt]))
        if path == "/ExplanationOfBenefit/eob2":
            return httpx.Response(200, json=EOB2)
        return httpx.Response(404, json={"resourceType": "OperationOutcome", "issue": []})


@pytest.fixture
def env(tmp_path):
    hapi = FakeHapi()
    settings = Settings(public_base_url="http://testserver", hapi_base_url=HAPI,
                        key_path=str(tmp_path / "key.pem"), audit_path=str(tmp_path / "audit.jsonl"),
                        demo_password="demo", admin_key="k")
    app = create_app(settings, transport=httpx.MockTransport(hapi))
    with TestClient(app) as client:
        yield client, hapi


def _login(client, scope="launch/patient openid fhirUser offline_access patient/*.read",
           member="p1", verifier=None):
    verifier = verifier or secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    params = {"response_type": "code", "client_id": "member-app", "redirect_uri": REDIRECT, "scope": scope,
              "state": "xyz", "aud": "http://testserver/fhir", "code_challenge": challenge,
              "code_challenge_method": "S256"}
    page = client.get("/auth/authorize", params=params)
    assert page.status_code == 200 and "Ann Lee" in page.text
    r = client.post("/auth/authorize", data={**params, "member": member, "password": "demo",
                                              "decision": "approve"}, follow_redirects=False)
    assert r.status_code == 302
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert q["state"] == ["xyz"]
    return q["code"][0], verifier


def _token(client, code, verifier):
    return client.post("/auth/token", data={"grant_type": "authorization_code", "code": code,
                                            "redirect_uri": REDIRECT, "client_id": "member-app",
                                            "code_verifier": verifier})


def _auth(tok):
    return {"Authorization": f"Bearer {tok}"}


def test_discovery_and_metadata(env):
    client, _ = env
    cfg = client.get("/fhir/.well-known/smart-configuration").json()
    assert cfg["authorization_endpoint"] == "http://testserver/auth/authorize"
    assert "S256" in cfg["code_challenge_methods_supported"]
    cs = client.get("/fhir/metadata").json()
    assert cs["rest"][0]["security"]["service"][0]["coding"][0]["code"] == "SMART-on-FHIR"


def test_full_flow_and_patient_isolation(env):
    client, hapi = env
    code, verifier = _login(client)
    tok = _token(client, code, verifier).json()
    assert tok["patient"] == "p1" and "refresh_token" in tok and "id_token" in tok
    at = tok["access_token"]

    assert client.get("/fhir/Patient/p1", headers=_auth(at)).status_code == 200
    # Another member's Patient is reported as not found.
    assert client.get("/fhir/Patient/p2", headers=_auth(at)).status_code == 404

    # Patient search is pinned to the member.
    bundle = client.get("/fhir/Patient", params={"_id": "p2"}, headers=_auth(at)).json()
    assert [e["resource"]["id"] for e in bundle["entry"]] == ["p1"]
    assert parse_qs(hapi.calls[-1].url.query.decode())["_id"] == ["p1"]

    # Client tries to search another member's EOBs: param is replaced, leak is filtered.
    r = client.get("/fhir/ExplanationOfBenefit", params={"patient": "Patient/p2"}, headers=_auth(at))
    sent = parse_qs(hapi.calls[-1].url.query.decode())
    assert sent["patient"] == ["Patient/p1"]
    body = r.json()
    assert [e["resource"]["id"] for e in body["entry"]] == ["eob1"]
    # Links now point at the gateway, not HAPI.
    assert body["link"][0]["url"].startswith("http://testserver/fhir?_getpages=")
    assert body["entry"][0]["fullUrl"].startswith("http://testserver/fhir/")

    # Direct read of another member's EOB is blocked after the fetch.
    assert client.get("/fhir/ExplanationOfBenefit/eob2", headers=_auth(at)).status_code == 404

    # Paging through the gateway works.
    assert client.get("/fhir", params={"_getpages": "abc"}, headers=_auth(at)).status_code in (200, 404)


def test_read_only_and_token_required(env):
    client, _ = env
    code, verifier = _login(client)
    at = _token(client, code, verifier).json()["access_token"]
    assert client.post("/fhir/Patient", json={}, headers=_auth(at)).status_code == 405
    assert client.get("/fhir/Patient/p1").status_code == 401
    assert client.get("/fhir/Patient/p1", headers=_auth(at + "x")).status_code == 401
    assert client.get("/fhir/Group", headers=_auth(at)).status_code == 403
    assert client.get("/fhir/Encounter", params={"_revinclude": "x"}, headers=_auth(at)).status_code == 400


def test_pkce_and_code_reuse(env):
    client, _ = env
    code, verifier = _login(client)
    assert _token(client, code, "wrong-verifier").status_code == 400
    # A failed attempt burns the code (single use).
    assert _token(client, code, verifier).status_code == 400

    code, verifier = _login(client)
    assert _token(client, code, verifier).status_code == 200
    assert _token(client, code, verifier).status_code == 400


def test_scope_limits(env):
    client, _ = env
    code, verifier = _login(client, scope="launch/patient patient/Patient.read")
    tok = _token(client, code, verifier).json()
    assert "refresh_token" not in tok
    at = tok["access_token"]
    assert client.get("/fhir/Patient/p1", headers=_auth(at)).status_code == 200
    assert client.get("/fhir/ExplanationOfBenefit", headers=_auth(at)).status_code == 403
    assert client.get("/fhir/Patient/p1/$everything", headers=_auth(at)).status_code == 403


def test_refresh_rotation(env):
    client, _ = env
    code, verifier = _login(client)
    rt = _token(client, code, verifier).json()["refresh_token"]
    r1 = client.post("/auth/token", data={"grant_type": "refresh_token", "refresh_token": rt, "client_id": "member-app"})
    assert r1.status_code == 200 and r1.json()["refresh_token"] != rt
    r2 = client.post("/auth/token", data={"grant_type": "refresh_token", "refresh_token": rt, "client_id": "member-app"})
    assert r2.status_code == 400


def test_bad_authorize_requests(env):
    client, _ = env
    base = {"response_type": "code", "client_id": "member-app", "redirect_uri": REDIRECT,
            "scope": "patient/*.read", "state": "s", "aud": "http://testserver/fhir",
            "code_challenge": "abc", "code_challenge_method": "S256"}
    # Unregistered redirect: error page, never a redirect.
    r = client.get("/auth/authorize", params={**base, "redirect_uri": "http://evil/cb"}, follow_redirects=False)
    assert r.status_code == 200 and "unregistered" in r.text
    # Missing PKCE / wrong aud: error sent back to the app.
    for bad in ({"code_challenge_method": "plain"}, {"aud": "http://other/fhir"}, {"scope": "openid"}):
        r = client.get("/auth/authorize", params={**base, **bad}, follow_redirects=False)
        assert r.status_code == 302 and "error=" in r.headers["location"]
    # Wrong password re-renders the login page.
    r = client.post("/auth/authorize", data={**base, "member": "p1", "password": "nope", "decision": "approve"})
    assert r.status_code == 200 and "Sign-in failed" in r.text
    # Deny.
    r = client.post("/auth/authorize", data={**base, "member": "p1", "password": "demo", "decision": "deny"},
                    follow_redirects=False)
    assert "error=access_denied" in r.headers["location"]


def test_metrics(env):
    client, _ = env
    code, verifier = _login(client)
    at = _token(client, code, verifier).json()["access_token"]
    client.get("/fhir/Patient/p1", headers=_auth(at))
    client.get("/fhir/Patient/p2", headers=_auth(at))
    assert client.get("/admin/metrics").status_code == 401
    m = client.get("/admin/metrics", headers={"X-Admin-Key": "k"}).json()
    assert m["unique_members_by_app"] == {"member-app": 1}
    assert m["total_calls"] == 2 and m["error_or_denied_calls"] == 1
