"""Provider Access API tests: backend-services token + Group bulk export against a fake HAPI."""
import json
import time
import uuid
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from app.config import Settings
from app.main import create_app
from app.policy import (PolicyError, export_line_visible, group_member_ids, plan_system_request,
                        system_export_types, system_scope_covered)

HAPI = "http://hapi:8080/fhir"
TOKEN_URL = "http://testserver/auth/token"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


# ---------------------------------------------------------------- pure policy rules

def test_system_scope_rules():
    assert system_scope_covered("system/*.read", ["system/*.read"])
    assert system_scope_covered("system/Patient.read", ["system/*.read"])        # narrower is fine
    assert system_scope_covered("system/Condition.r", ["system/Condition.rs"])
    assert not system_scope_covered("system/*.read", ["system/Patient.read"])    # wider is not
    assert not system_scope_covered("system/Patient.cruds", ["system/*.read"])   # no write
    assert not system_scope_covered("patient/*.read", ["system/*.read"])         # wrong kind of scope
    assert system_export_types("system/Patient.read system/Condition.rs") == {"Patient", "Condition"}
    assert system_export_types("system/Condition.s") == set()                    # search-only can't export
    assert system_export_types("system/Practitioner.read") == set()              # reference data is not exported
    assert system_export_types("patient/*.read") == set()                        # member scopes grant nothing here


def test_export_request_is_pinned():
    plan = plan_system_request("GET", "Group/g1/$export", [], "system/Patient.read system/Condition.read", ["g1"])
    # No _type from the client: we still send an explicit list, limited by scope.
    assert plan.kind == "kickoff" and plan.types == ("Condition", "Patient")
    assert ("_type", "Condition,Patient") in plan.params

    plan = plan_system_request("GET", "Group/g1/$export", [("_type", "Patient"), ("_since", "2024-01-01")],
                               "system/*.read", ["g1"])
    assert plan.types == ("Patient",) and ("_since", "2024-01-01") in plan.params


@pytest.mark.parametrize("method,path,params,scope,status", [
    ("GET", "Group/g2/$export", [], "system/*.read", 404),                             # another provider's group
    ("GET", "Group/g1/$export", [("_typeFilter", "Patient?name=x")], "system/*.read", 400),
    ("GET", "Group/g1/$export", [("_outputFormat", "application/json")], "system/*.read", 400),
    ("GET", "Group/g1/$export", [("_type", "Condition")], "system/Patient.read", 403),  # outside scope
    ("GET", "Group/g1/$export", [("_type", "Practitioner")], "system/*.read", 403),     # not exposed
    ("GET", "Group/g1/$export", [("_type", "Group")], "system/*.read", 403),
    ("GET", "Group/g1/$export", [], "patient/*.read", 403),                             # no system scope
    ("POST", "Group/g1/$export", [], "system/*.read", 405),                             # read-only
    ("DELETE", "$export-poll-status", [("_jobId", "j")], "system/*.read", 405),
    ("GET", "Patient/p1", [], "system/*.read", 403),                                    # no per-patient API
    ("GET", "Patient", [], "system/*.read", 403),
    ("GET", "Group/g1", [], "system/*.read", 403),
    ("GET", "Patient/$export", [], "system/*.read", 403),                               # all-patients export
    ("GET", "$export", [], "system/*.read", 403),                                       # system export
    ("GET", "$export-poll-status", [], "system/*.read", 400),
    ("GET", "", [], "system/*.read", 403),
])
def test_system_request_refusals(method, path, params, scope, status):
    with pytest.raises(PolicyError) as e:
        plan_system_request(method, path, params, scope, ["g1"])
    assert e.value.status == status


def test_export_line_check():
    members, types = {"p1", "p2"}, ("Condition", "Patient")
    assert export_line_visible({"resourceType": "Patient", "id": "p1"}, members, types)
    assert export_line_visible({"resourceType": "Condition", "subject": {"reference": "Patient/p2"}}, members, types)
    assert not export_line_visible({"resourceType": "Patient", "id": "p3"}, members, types)                 # not attributed
    assert not export_line_visible({"resourceType": "Condition", "subject": {"reference": "Patient/p3"}}, members, types)
    assert not export_line_visible({"resourceType": "Condition"}, members, types)                           # no owner
    assert not export_line_visible({"resourceType": "Encounter", "subject": {"reference": "Patient/p1"}}, members, types)  # type not asked for
    assert not export_line_visible({"resourceType": "Practitioner", "id": "x"}, members, ("Practitioner",))

    group = {"member": [{"entity": {"reference": "Patient/p1"}},
                        {"entity": {"reference": "Patient/p9"}, "inactive": True},
                        {"entity": {"reference": "Practitioner/d1"}}]}
    assert group_member_ids(group) == {"p1"}


# ---------------------------------------------------------------- fake HAPI + fixtures

def _ndjson(*resources) -> bytes:
    return ("\n".join(json.dumps(r) for r in resources) + "\n").encode()


class FakeHapi:
    """Group g1 = {p1, p2}. Its Condition file wrongly contains p3's data too."""
    def __init__(self):
        self.calls, self.polls = [], 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path.removeprefix("/fhir")
        if path == "/Group/g1":
            return httpx.Response(200, json={"resourceType": "Group", "id": "g1", "member": [
                {"entity": {"reference": "Patient/p1"}}, {"entity": {"reference": "Patient/p2"}}]})
        if path == "/Group/g1/$export":
            return httpx.Response(202, headers={"Content-Location": f"{HAPI}/$export-poll-status?_jobId=job1"})
        if path == "/$export-poll-status":
            self.polls += 1
            if self.polls == 1:
                return httpx.Response(202, headers={"X-Progress": "working", "Retry-After": "120"})
            return httpx.Response(200, json={
                "transactionTime": "2026-01-01T00:00:00Z", "request": f"{HAPI}/Group/g1/$export?_type=Condition,Patient",
                "requiresAccessToken": False,
                "output": [{"type": "Patient", "url": f"{HAPI}/Binary/f1"},
                           {"type": "Condition", "url": f"{HAPI}/Binary/f2"},
                           {"type": "ExplanationOfBenefit", "url": f"{HAPI}/Binary/f3"},
                           {"type": "Group", "url": f"{HAPI}/Binary/f9"}],     # a type nobody asked for
                "error": []})
        if path == "/Binary/f3":
            return httpx.Response(200, content=_ndjson(
                {"resourceType": "ExplanationOfBenefit", "id": "e1", "patient": {"reference": "Patient/p1"},
                 "payment": {"amount": {"value": 80}}, "total": [{"amount": {"value": 100}}],
                 "item": [{"sequence": 1, "productOrService": {"text": "visit"}, "net": {"value": 100}}]}))
        if path == "/Binary/f1":
            return httpx.Response(200, content=_ndjson({"resourceType": "Patient", "id": "p1"},
                                                       {"resourceType": "Patient", "id": "p2"}))
        if path == "/Binary/f2":
            body = _ndjson({"resourceType": "Condition", "id": "c1", "subject": {"reference": "Patient/p1"}},
                           {"resourceType": "Condition", "id": "c3", "subject": {"reference": "Patient/p3"}},
                           {"resourceType": "Practitioner", "id": "d1"}) + b"this is not json\n"
            return httpx.Response(200, content=body)
        return httpx.Response(404, json={"resourceType": "OperationOutcome", "issue": []})


def _keypair(kid: str):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = {**json.loads(RSAAlgorithm.to_jwk(private.public_key())), "kid": kid}
    return private, {"keys": [public_jwk]}


KEY_A, JWKS_A = _keypair("key-a")
KEY_B, JWKS_B = _keypair("key-b")


@pytest.fixture
def env(tmp_path):
    hapi = FakeHapi()
    audit_path = tmp_path / "audit.jsonl"
    settings = Settings(
        public_base_url="http://testserver", hapi_base_url=HAPI, key_path=str(tmp_path / "key.pem"),
        audit_path=str(audit_path), demo_password="demo", admin_key="k",
        backend_clients={
            "provider-a": {"name": "A", "jwks": JWKS_A, "scopes": ["system/*.read"], "groups": ["g1"]},
            "provider-b": {"name": "B", "jwks": JWKS_B, "scopes": ["system/Patient.read"], "groups": ["g2"]},
        })
    with TestClient(create_app(settings, transport=httpx.MockTransport(hapi))) as client:
        yield client, hapi, audit_path


def _assertion(client_id="provider-a", key=KEY_A, kid="key-a", alg="RS384", **overrides):
    now = int(time.time())
    claims = {"iss": client_id, "sub": client_id, "aud": TOKEN_URL, "exp": now + 120, "jti": uuid.uuid4().hex}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid} if kid else {})


def _token(client, assertion=None, scope="system/*.read", **form):
    data = {"grant_type": "client_credentials", "scope": scope, "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": assertion or _assertion()}
    data.update(form)
    return client.post("/auth/token", data=data)


def _auth(tok):
    return {"Authorization": f"Bearer {tok}"}


def _audit(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---------------------------------------------------------------- token endpoint

def test_backend_token_and_discovery(env):
    client, _, _ = env
    cfg = client.get("/fhir/.well-known/smart-configuration").json()
    assert "client_credentials" in cfg["grant_types_supported"]
    assert "private_key_jwt" in cfg["token_endpoint_auth_methods_supported"]
    assert cfg["token_endpoint_auth_signing_alg_values_supported"] == ["RS384", "ES384"]

    r = _token(client)
    assert r.status_code == 200
    body = r.json()
    assert body["scope"] == "system/*.read" and body["expires_in"] == 300
    # A system token is not tied to a member and cannot be refreshed.
    assert "refresh_token" not in body and "patient" not in body and "id_token" not in body
    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert "patient" not in claims and claims["client_id"] == "provider-a"


@pytest.mark.parametrize("why,build", [
    ("signed with another client's key", lambda: _assertion(key=KEY_B)),
    ("key id not registered for this client", lambda: _assertion(kid="key-b")),
    ("no key id", lambda: _assertion(kid=None)),
    ("made for a different token endpoint", lambda: _assertion(aud="http://other/auth/token")),
    ("expired", lambda: _assertion(exp=int(time.time()) - 10)),
    ("lives longer than 5 minutes", lambda: _assertion(exp=int(time.time()) + 3600)),
    ("weaker algorithm than SMART allows", lambda: _assertion(alg="RS256")),
    ("iss and sub differ", lambda: _assertion(sub="someone-else")),
    ("no jti", lambda: _assertion(jti=None)),
    ("unknown client", lambda: _assertion(client_id="nobody")),
    ("member app is not a backend client", lambda: _assertion(client_id="member-app")),
    ("not a JWT", lambda: "garbage"),
])
def test_bad_client_assertions_are_refused(env, why, build):
    client, _, audit_path = env
    r = _token(client, build())
    assert r.status_code == 401 and r.json()["error"] == "invalid_client", why
    # The caller learns nothing specific; the audit log records the real reason.
    assert r.json()["error_description"] == "Client authentication failed"
    assert _audit(audit_path)[-1]["event"] == "token_denied"


def test_assertion_is_single_use_and_type_is_required(env):
    client, _, _ = env
    assertion = _assertion()
    assert _token(client, assertion).status_code == 200
    assert _token(client, assertion).status_code == 401          # replay of the same jti
    assert _token(client, client_assertion_type="wrong").status_code == 401
    assert client.post("/auth/token", data={"grant_type": "client_credentials", "client_id": "provider-a",
                                            "scope": "system/*.read"}).status_code == 401   # no assertion at all


def test_backend_scopes_are_limited_to_registration(env):
    client, _, _ = env
    # Member scopes are never granted to a backend client.
    assert _token(client, scope="patient/*.read openid offline_access").json()["error"] == "invalid_scope"
    assert _token(client, scope="system/*.read patient/*.read").json()["scope"] == "system/*.read"
    # provider-b is registered for Patient only: the wider scope is dropped, the narrower one granted.
    b = lambda: _assertion(client_id="provider-b", key=KEY_B, kid="key-b")
    assert _token(client, b(), scope="system/*.read").json()["error"] == "invalid_scope"
    assert _token(client, b(), scope="system/*.read system/Patient.read").json()["scope"] == "system/Patient.read"


def test_member_login_cannot_obtain_system_scopes(env):
    client, _, _ = env
    params = {"response_type": "code", "client_id": "member-app", "redirect_uri": "http://localhost:8501/callback",
              "state": "s", "aud": "http://testserver/fhir", "code_challenge": "abc", "code_challenge_method": "S256"}
    r = client.get("/auth/authorize", params={**params, "scope": "system/*.read"}, follow_redirects=False)
    assert r.status_code == 302 and "error=invalid_scope" in r.headers["location"]


# ---------------------------------------------------------------- bulk export

def test_bulk_export_flow_and_cohort_filter(env):
    client, hapi, audit_path = env
    at = _token(client).json()["access_token"]

    # Kick-off must be asynchronous.
    assert client.get("/fhir/Group/g1/$export", headers=_auth(at)).status_code == 400
    r = client.get("/fhir/Group/g1/$export", params={"_type": "Patient,Condition"},
                   headers={**_auth(at), "Prefer": "respond-async"})
    assert r.status_code == 202
    status_url = r.headers["content-location"]
    assert status_url == "http://testserver/fhir/$export-poll-status?_jobId=job1"     # gateway, not HAPI
    sent = parse_qs(hapi.calls[-1].url.query.decode())
    assert sent["_type"] == ["Condition,Patient"] and sent["_outputFormat"] == ["application/fhir+ndjson"]

    # Status: in progress, then a manifest whose links all point at the gateway.
    r = client.get(status_url, headers=_auth(at))
    assert r.status_code == 202 and r.headers["retry-after"] == "5"
    manifest = client.get(status_url, headers=_auth(at)).json()
    assert manifest["requiresAccessToken"] is True
    assert manifest["request"].startswith("http://testserver/fhir/Group/g1/$export")
    assert manifest["output"] == [{"type": "Patient", "url": "http://testserver/fhir/Binary/f1"},
                                  {"type": "Condition", "url": "http://testserver/fhir/Binary/f2"}]

    # Download: only attributed members' resources of the requested types come through.
    r = client.get("/fhir/Binary/f2", headers=_auth(at))
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/fhir+ndjson")
    assert [json.loads(line)["id"] for line in r.text.splitlines()] == ["c1"]
    last = _audit(audit_path)[-1]
    assert last["entries"] == 1 and last["dropped"] == 3 and last["client_id"] == "provider-a"
    patients = client.get("/fhir/Binary/f1", headers=_auth(at)).text.splitlines()
    assert [json.loads(line)["id"] for line in patients] == ["p1", "p2"]

    # Files that weren't in this job's manifest don't exist as far as the client can tell.
    assert client.get("/fhir/Binary/f9", headers=_auth(at)).status_code == 404
    assert client.get("/fhir/Binary/anything", headers=_auth(at)).status_code == 404
    # Tokens are required for every step.
    assert client.get(status_url).status_code == 401 and client.get("/fhir/Binary/f2").status_code == 401

    m = client.get("/admin/metrics", headers={"X-Admin-Key": "k"}).json()
    assert m["bulk_exports_by_provider"] == {"provider-a": 1}


def test_bulk_export_has_no_cost_amounts(env):
    client, _, _ = env
    at = _token(client).json()["access_token"]
    assert client.get("/fhir/Group/g1/$export", params={"_type": "ExplanationOfBenefit"},
                      headers={**_auth(at), "Prefer": "respond-async"}).status_code == 202
    client.get("/fhir/$export-poll-status?_jobId=job1", headers=_auth(at))
    manifest = client.get("/fhir/$export-poll-status?_jobId=job1", headers=_auth(at)).json()
    assert [f["type"] for f in manifest["output"]] == ["ExplanationOfBenefit"]
    eob = json.loads(client.get("/fhir/Binary/f3", headers=_auth(at)).text)
    # The claim is there, with what was done, but not what it cost or what was paid.
    assert eob["id"] == "e1" and eob["item"] == [{"sequence": 1, "productOrService": {"text": "visit"}}]
    assert "payment" not in eob and "total" not in eob


def test_one_provider_cannot_reach_anothers_export(env):
    client, _, _ = env
    a = _token(client).json()["access_token"]
    b = _token(client, _assertion(client_id="provider-b", key=KEY_B, kid="key-b"),
               scope="system/Patient.read").json()["access_token"]
    async_a, async_b = {**_auth(a), "Prefer": "respond-async"}, {**_auth(b), "Prefer": "respond-async"}

    assert client.get("/fhir/Group/g1/$export", headers=async_a).status_code == 202
    assert client.get("/fhir/$export-poll-status?_jobId=job1", headers=_auth(a)).status_code == 202
    assert client.get("/fhir/$export-poll-status?_jobId=job1", headers=_auth(a)).status_code == 200

    # Provider B: not its group, not its job, not its files. All "not found", never "forbidden".
    assert client.get("/fhir/Group/g1/$export", headers=async_b).status_code == 404
    assert client.get("/fhir/$export-poll-status?_jobId=job1", headers=_auth(b)).status_code == 404
    assert client.get("/fhir/Binary/f1", headers=_auth(b)).status_code == 404
    # Provider A can't export a group it isn't attributed to either.
    assert client.get("/fhir/Group/g2/$export", headers=async_a).status_code == 404


def test_system_token_cannot_use_the_member_api(env):
    client, _, _ = env
    at = _token(client).json()["access_token"]
    for path in ("Patient/p1", "Patient", "ExplanationOfBenefit", "Patient/p1/$everything", "Group/g1", "$export"):
        assert client.get(f"/fhir/{path}", headers=_auth(at)).status_code == 403, path
    assert client.get("/fhir", headers=_auth(at)).status_code == 403
    assert client.post("/fhir/Group/g1/$export", json={}, headers=_auth(at)).status_code == 405
    assert client.delete("/fhir/$export-poll-status?_jobId=job1", headers=_auth(at)).status_code == 405
    assert client.get("/fhir/Group/g1/$export", params={"_typeFilter": "x"},
                      headers={**_auth(at), "Prefer": "respond-async"}).status_code == 400


def test_member_token_cannot_use_bulk_export(env):
    client, hapi, _ = env
    # Sign a member token exactly as the gateway would (member p1 of the member app).
    s, now = client.app.state.settings, int(time.time())
    member = client.app.state.signer.sign({
        "iss": s.issuer, "aud": s.fhir_base, "sub": "member-p1", "client_id": "member-app",
        "patient": "p1", "scope": "patient/*.read", "iat": now, "exp": now + 60})
    headers = {**_auth(member), "Prefer": "respond-async"}
    assert client.get("/fhir/Group/g1/$export", headers=headers).status_code == 403
    assert client.get("/fhir/Binary/f1", headers=headers).status_code == 403
    assert client.get("/fhir/$export-poll-status?_jobId=job1", headers=headers).status_code == 404
    assert hapi.calls == []        # none of it ever reached HAPI

    # A token with no patient claim from a client that isn't a backend client is rejected outright.
    odd = client.app.state.signer.sign({
        "iss": s.issuer, "aud": s.fhir_base, "sub": "x", "client_id": "member-app",
        "scope": "system/*.read", "iat": now, "exp": now + 60})
    assert client.get("/fhir/Group/g1/$export", headers={**_auth(odd), "Prefer": "respond-async"}).status_code == 401
