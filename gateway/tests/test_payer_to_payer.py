"""Payer-to-Payer API tests: $member-match, consent-gated $everything, cost redaction."""
import copy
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
from app.policy import (EXPORT_TYPES, PolicyError, consent_refusal, filter_payer_bundle, match_member,
                        plan_payer_request, redact_financials, resource_visible)

HAPI = "http://hapi:8080/fhir"
NPI = "http://hl7.org/fhir/sid/us-npi"
US = {"system": NPI, "value": "1111111111"}            # the payer under test (old payer)
NEW_PAYER = {"system": NPI, "value": "2222222222"}     # payer-new
OTHER_PAYER = {"system": NPI, "value": "3333333333"}   # payer-other
TODAY = time.strftime("%Y-%m-%d", time.gmtime())


def _consent(recipient=NEW_PAYER, source=US, start="2020-01-01", end="2999-12-31", **overrides):
    """A consent shaped like the HRex profile: member permits `source` to disclose to `recipient`."""
    def actor(role_code, ident):
        return {"role": {"coding": [{"code": role_code}]}, "reference": {"identifier": ident}}
    consent = {
        "resourceType": "Consent", "status": "active",
        "scope": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/consentscope", "code": "patient-privacy"}]},
        "category": [{"coding": [{"system": "http://terminology.hl7.org/CodeSystem/v3-ActCode", "code": "IDSCL"}]}],
        "patient": {"reference": "Patient/new-payer-local-id"},
        "dateTime": "2026-01-01T00:00:00Z",
        "policy": [{"uri": "http://hl7.org/fhir/us/davinci-hrex/StructureDefinition-hrex-consent.html#regular"}],
        "provision": {"type": "permit", "period": {"start": start, "end": end},
                      "actor": [actor("performer", source), actor("IRCP", recipient)],
                      "action": [{"coding": [{"code": "disclose"}]}]},
        "extension": [{"url": "http://example.org/not-validated", "valueString": "must not be stored"}],
    }
    consent.update(overrides)
    return consent


# ---------------------------------------------------------------- pure policy rules

def test_consent_must_pass_every_check():
    assert consent_refusal(_consent(), NEW_PAYER, US, TODAY) is None
    bad = {
        "inactive": _consent(status="inactive"),
        "draft": _consent(status="draft"),
        "wrong scope": _consent(scope={"coding": [{"code": "research"}]}),
        "wrong category": _consent(category=[{"coding": [{"code": "INFA"}]}]),
        "no policy": _consent(policy=[]),
        "unknown policy": _consent(policy=[{"uri": "http://example.org/anything"}]),
        "not started": _consent(start="2999-01-01"),
        "expired": _consent(end="2020-12-31"),
        "names another recipient": _consent(recipient=OTHER_PAYER),
        "names another source": _consent(source=OTHER_PAYER),
        "not a consent": {"resourceType": "Patient"},
    }
    for why, consent in bad.items():
        assert consent_refusal(consent, NEW_PAYER, US, TODAY), why
    deny = _consent()
    deny["provision"]["type"] = "deny"
    assert consent_refusal(deny, NEW_PAYER, US, TODAY)
    open_ended = _consent()
    del open_ended["provision"]["period"]["end"]
    assert consent_refusal(open_ended, NEW_PAYER, US, TODAY)
    no_actors = _consent()
    no_actors["provision"]["actor"] = []
    assert consent_refusal(no_actors, NEW_PAYER, US, TODAY)
    # The same consent is useless to a payer it does not name.
    assert consent_refusal(_consent(), OTHER_PAYER, US, TODAY)


P1 = {"resourceType": "Patient", "id": "p1", "gender": "female", "birthDate": "1980-01-01",
      "name": [{"family": "Lee", "given": ["Ann", "Marie"]}, {"use": "maiden", "family": "Park", "given": ["Ann"]}],
      "identifier": [{"system": "urn:member", "value": "M-001"}]}
P2 = {"resourceType": "Patient", "id": "p2", "gender": "female", "birthDate": "1980-01-01",
      "name": [{"family": "Lee", "given": ["Ann"]}], "identifier": [{"system": "urn:member", "value": "M-002"}]}
ASK = {"resourceType": "Patient", "name": [{"family": "LEE", "given": ["ann"]}], "birthDate": "1980-01-01", "gender": "female"}
COVERAGE = {"resourceType": "Coverage", "subscriberId": "M-001"}


def test_member_matching_never_guesses():
    assert match_member([P1, P2], ASK, COVERAGE)["id"] == "p1"            # the member ID settles it
    assert match_member([P1, P2], ASK, {"subscriberId": "M-002"})["id"] == "p2"
    assert match_member([P1], {**ASK, "name": [{"family": "Park", "given": ["Ann"]}]}, COVERAGE)["id"] == "p1"
    assert match_member([P1, P2], ASK, {"subscriberId": "M-999"}) is None    # right name, wrong member ID
    assert match_member([P1, P2], ASK, {}) is None                            # no member ID: demographics alone are not enough
    assert match_member([P1], {**ASK, "birthDate": "1980-01-02"}, COVERAGE) is None
    assert match_member([P1], {**ASK, "gender": "male"}, COVERAGE) is None
    assert match_member([P1], {**ASK, "name": [{"family": "Lee", "given": ["Bob"]}]}, COVERAGE) is None
    assert match_member([P1, copy.deepcopy(P1)], ASK, COVERAGE) is None       # two matches is no match
    assert match_member([], ASK, COVERAGE) is None


@pytest.mark.parametrize("method,path,params,scope,status", [
    ("GET", "Patient/$member-match", [], "system/*.read", 405),
    ("POST", "Patient/$member-match", [("x", "1")], "system/*.read", 400),
    ("POST", "Patient/$member-match", [], "system/Condition.read", 403),
    ("POST", "Patient/p1/$everything", [], "system/*.read", 405),
    ("POST", "Patient", [], "system/*.read", 405),                      # still no writes
    ("PUT", "Consent/c1", [], "system/*.read", 405),
    ("DELETE", "Consent/c1", [], "system/*.read", 405),
    ("GET", "Patient/p1/$everything", [], "system/Patient.read", 403),  # needs wildcard read
    ("GET", "Patient/p1/$everything", [("_type", "Consent")], "system/*.read", 400),
    ("GET", "Patient/p1", [], "system/*.read", 403),
    ("GET", "Patient", [("name", "Lee")], "system/*.read", 403),        # no browsing for members
    ("GET", "Consent", [], "system/*.read", 403),
    ("GET", "Group/g1/$export", [], "system/*.read", 403),              # payers don't get bulk export
    ("GET", "", [], "system/*.read", 400),
    ("GET", "", [("_getpages", "abc"), ("patient", "p2")], "system/*.read", 400),
])
def test_payer_request_refusals(method, path, params, scope, status):
    with pytest.raises(PolicyError) as e:
        plan_payer_request(method, path, params, scope)
    assert e.value.status == status


def test_cost_amounts_are_removed():
    eob = {"resourceType": "ExplanationOfBenefit", "id": "e1", "patient": {"reference": "Patient/p1"},
           "total": [{"amount": {"value": 100}}], "payment": {"amount": {"value": 80}},
           "benefitBalance": [{}], "adjudication": [{}],
           "item": [{"sequence": 1, "productOrService": {"text": "visit"}, "net": {"value": 100},
                     "unitPrice": {"value": 100}, "adjudication": [{"amount": {"value": 80}}],
                     "detail": [{"sequence": 1, "net": {"value": 5}, "subDetail": [{"sequence": 1, "unitPrice": {"value": 5}}]}]}]}
    out = redact_financials(eob)
    assert "value" not in json.dumps(out)                                   # no amount survives anywhere
    assert out["item"][0]["productOrService"] == {"text": "visit"}          # clinical content stays
    assert out["patient"] == eob["patient"] and "total" in eob              # original untouched
    claim = redact_financials({"resourceType": "Claim", "total": {"value": 9}, "item": [{"net": {"value": 9}, "sequence": 1}]})
    assert claim == {"resourceType": "Claim", "item": [{"sequence": 1}]}
    condition = {"resourceType": "Condition", "total": "kept"}
    assert redact_financials(condition) is condition


def test_payer_bundle_filter_and_consent_visibility():
    bundle = {"resourceType": "Bundle", "entry": [
        {"resource": P1},
        {"resource": {"resourceType": "ExplanationOfBenefit", "id": "e1", "patient": {"reference": "Patient/p1"}, "payment": {}}},
        {"resource": {"resourceType": "ExplanationOfBenefit", "id": "e2", "patient": {"reference": "Patient/p2"}}},
        {"resource": {"resourceType": "Consent", "id": "c1", "patient": {"reference": "Patient/p1"}}},
    ]}
    out, dropped = filter_payer_bundle(bundle, "p1")
    assert [e["resource"]["id"] for e in out["entry"]] == ["p1", "e1"] and dropped == 1
    assert "payment" not in out["entry"][1]["resource"]
    # A member can see their own consents, never another member's; providers never get them in bulk.
    assert resource_visible({"resourceType": "Consent", "patient": {"reference": "Patient/p1"}}, "p1")
    assert not resource_visible({"resourceType": "Consent", "patient": {"reference": "Patient/p2"}}, "p1")
    assert "Consent" not in EXPORT_TYPES


# ---------------------------------------------------------------- fake HAPI + fixtures

class FakeHapi:
    def __init__(self):
        self.calls, self.consents = [], {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path, q = request.url.path.removeprefix("/fhir"), parse_qs(request.url.query.decode())
        entries = lambda *rs: {"resourceType": "Bundle", "entry": [{"fullUrl": f"{HAPI}/{r['resourceType']}/{r['id']}", "resource": r} for r in rs]}
        if path == "/Patient" and request.method == "GET":
            return httpx.Response(200, json=entries(*[p for p in (P1, P2) if q.get("family", [""])[0].lower() == "lee"]))
        if path.startswith("/Consent/") and request.method == "PUT":
            self.consents[path.rsplit("/", 1)[1]] = json.loads(request.content)
            return httpx.Response(201, json={})
        if path == "/Consent":
            wanted = q["patient"][0]
            return httpx.Response(200, json=entries(*[c for c in self.consents.values()
                                                      if c["patient"]["reference"] == wanted and c["status"] in q["status"]]))
        if path == "/Patient/p1/$everything" or (path == "" and q.get("_getpages") == ["page1"]):
            body = entries(
                P1,
                {"resourceType": "ExplanationOfBenefit", "id": "e1", "patient": {"reference": "Patient/p1"},
                 "payment": {"amount": {"value": 80}}, "item": [{"sequence": 1, "net": {"value": 100}}]},
                {"resourceType": "ExplanationOfBenefit", "id": "e2", "patient": {"reference": "Patient/p2"}},   # a leak
                *self.consents.values())
            body["link"] = [{"relation": "next", "url": f"{HAPI}?_getpages=page1&_getpagesoffset=20&_count=20"}]
            return httpx.Response(200, json=body)
        return httpx.Response(404, json={"resourceType": "OperationOutcome", "issue": []})


def _keypair(kid):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, {"keys": [{**json.loads(RSAAlgorithm.to_jwk(private.public_key())), "kid": kid}]}


KEYS = {name: _keypair(name) for name in ("payer-new", "payer-other", "provider-a")}


@pytest.fixture
def env(tmp_path):
    hapi, audit_path = FakeHapi(), tmp_path / "audit.jsonl"
    settings = Settings(
        public_base_url="http://testserver", hapi_base_url=HAPI, key_path=str(tmp_path / "key.pem"),
        audit_path=str(audit_path), demo_password="demo", admin_key="k", organization=US,
        backend_clients={
            "payer-new": {"role": "payer", "jwks": KEYS["payer-new"][1], "scopes": ["system/*.read"], "organization": NEW_PAYER},
            "payer-other": {"role": "payer", "jwks": KEYS["payer-other"][1], "scopes": ["system/*.read"], "organization": OTHER_PAYER},
            "provider-a": {"role": "provider", "jwks": KEYS["provider-a"][1], "scopes": ["system/*.read"], "groups": ["g1"]},
        })
    with TestClient(create_app(settings, transport=httpx.MockTransport(hapi))) as client:
        yield client, hapi, audit_path


def _token(client, who="payer-new"):
    now = int(time.time())
    assertion = jwt.encode({"iss": who, "sub": who, "aud": "http://testserver/auth/token", "exp": now + 120,
                            "jti": uuid.uuid4().hex}, KEYS[who][0], algorithm="RS384", headers={"kid": who})
    r = client.post("/auth/token", data={
        "grant_type": "client_credentials", "scope": "system/*.read", "client_assertion": assertion,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _match_body(consent=None, member=ASK, coverage=COVERAGE):
    return {"resourceType": "Parameters", "parameter": [
        {"name": "MemberPatient", "resource": member}, {"name": "CoverageToMatch", "resource": coverage},
        {"name": "Consent", "resource": consent or _consent()}]}


def _audit(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---------------------------------------------------------------- the flow

def test_member_match_then_everything(env):
    client, hapi, audit_path = env
    auth = _token(client)

    r = client.post("/fhir/Patient/$member-match", json=_match_body(), headers=auth)
    assert r.status_code == 200
    params = {p["name"]: p for p in r.json()["parameter"]}
    assert params["MemberIdentifier"]["valueIdentifier"]["value"] == "p1"
    assert params["MemberId"]["valueReference"] == {"reference": "Patient/p1"}

    # The opt-in is on file against OUR patient id, and holds only what we validated.
    stored = hapi.consents["p2p-payer-new-p1"]
    assert stored["patient"] == {"reference": "Patient/p1"} and stored["status"] == "active"
    assert "extension" not in stored
    assert _audit(audit_path)[-1]["consent"] == "p2p-payer-new-p1"

    r = client.get("/fhir/Patient/p1/$everything", headers=auth)
    assert r.status_code == 200
    body = r.json()
    # Only this member's data; no consent records; no cost amounts; links on the gateway.
    assert [e["resource"]["id"] for e in body["entry"]] == ["p1", "e1"]
    assert "payment" not in body["entry"][1]["resource"] and "net" not in body["entry"][1]["resource"]["item"][0]
    assert body["link"][0]["url"].startswith("http://testserver/fhir?_getpages=page1")
    last = _audit(audit_path)[-1]
    assert last["dropped"] == 1 and last["member"] == "p1" and last["consent"] == "p2p-payer-new-p1"

    # Paging works for the payer that started it, and only for that payer.
    assert client.get(body["link"][0]["url"], headers=auth).status_code == 200
    assert client.get(body["link"][0]["url"], headers=_token(client, "payer-other")).status_code == 404
    assert client.get("/fhir?_getpages=unknown", headers=auth).status_code == 404

    m = client.get("/admin/metrics", headers={"X-Admin-Key": "k"}).json()
    assert m["members_sent_to_payer"] == {"payer-new": 1}
    assert m["unique_members_by_app"] == {}        # Patient Access numbers are not affected


def test_no_consent_no_data(env):
    client, hapi, _ = env
    auth, other = _token(client), _token(client, "payer-other")
    # Before any consent exists: a real member and a made-up one look exactly the same.
    assert client.get("/fhir/Patient/p1/$everything", headers=auth).status_code == 404
    assert client.get("/fhir/Patient/nobody/$everything", headers=auth).status_code == 404

    assert client.post("/fhir/Patient/$member-match", json=_match_body(), headers=auth).status_code == 200
    assert client.get("/fhir/Patient/p1/$everything", headers=auth).status_code == 200
    # The consent names payer-new. Another payer gets nothing, and neither does anyone for another member.
    assert client.get("/fhir/Patient/p1/$everything", headers=other).status_code == 404
    assert client.get("/fhir/Patient/p2/$everything", headers=auth).status_code == 404

    # The member withdraws: access stops on the very next request.
    hapi.consents["p2p-payer-new-p1"]["status"] = "inactive"
    assert client.get("/fhir/Patient/p1/$everything", headers=auth).status_code == 404
    assert client.get("/fhir?_getpages=page1", headers=auth).status_code == 404

    # A consent on file that has since expired doesn't count either.
    hapi.consents["p2p-payer-new-p1"]["status"] = "active"
    hapi.consents["p2p-payer-new-p1"]["provision"]["period"]["end"] = "2020-01-01"
    assert client.get("/fhir/Patient/p1/$everything", headers=auth).status_code == 404


def test_member_match_refusals(env):
    client, hapi, audit_path = env
    auth = _token(client)
    post = lambda body, headers=auth: client.post("/fhir/Patient/$member-match", json=body, headers=headers)

    # Consent problems are refused BEFORE we look anyone up.
    for consent in (_consent(recipient=OTHER_PAYER), _consent(end="2020-01-01"), _consent(status="draft")):
        hapi.calls.clear()
        assert post(_match_body(consent)).status_code == 422
        assert hapi.calls == []
    # A payer can't present a consent that was given to a different payer.
    assert post(_match_body(), _token(client, "payer-other")).status_code == 422

    # No match and ambiguous match give the identical answer.
    wrong_id = post(_match_body(coverage={"subscriberId": "M-999"}))
    unknown = post(_match_body(member={**ASK, "name": [{"family": "Nobody", "given": ["X"]}]}))
    assert wrong_id.status_code == unknown.status_code == 422 and wrong_id.json() == unknown.json()
    assert hapi.consents == {}                      # nothing is filed unless the match succeeds
    assert _audit(audit_path)[-1]["reason"].startswith("no unique match")

    # Malformed requests.
    assert post({"resourceType": "Parameters", "parameter": []}).status_code == 400
    assert post({"resourceType": "Bundle"}).status_code == 400
    assert client.post("/fhir/Patient/$member-match", content=b"not json", headers=auth).status_code == 400
    assert client.post("/fhir/Patient/$member-match", content=b" " * 300_000, headers=auth).status_code == 400
    assert client.post("/fhir/Patient/$member-match", json=_match_body()).status_code == 401     # no token


def test_roles_do_not_mix(env):
    client, hapi, _ = env
    payer, provider = _token(client), _token(client, "provider-a")
    s, now = client.app.state.settings, int(time.time())
    member = {"Authorization": "Bearer " + client.app.state.signer.sign({
        "iss": s.issuer, "aud": s.fhir_base, "sub": "member-p1", "client_id": "member-app",
        "patient": "p1", "scope": "patient/*.read", "iat": now, "exp": now + 60})}

    # Only a payer client can call $member-match: POST stays 405 for everyone else.
    assert client.post("/fhir/Patient/$member-match", json=_match_body(), headers=provider).status_code == 405
    assert client.post("/fhir/Patient/$member-match", json=_match_body(), headers=member).status_code == 405
    assert hapi.consents == {}
    # A provider can't use the payer's per-member read, even for a member with a consent on file.
    assert client.post("/fhir/Patient/$member-match", json=_match_body(), headers=payer).status_code == 200
    assert client.get("/fhir/Patient/p1/$everything", headers=provider).status_code == 403
    # A payer can't bulk export, browse, or write.
    assert client.get("/fhir/Group/g1/$export", headers={**payer, "Prefer": "respond-async"}).status_code == 403
    assert client.get("/fhir/Patient", headers=payer).status_code == 403
    assert client.get("/fhir/Consent", headers=payer).status_code == 403
    assert client.put("/fhir/Consent/p2p-payer-new-p1", json={}, headers=payer).status_code == 405
    assert client.delete("/fhir/Consent/p2p-payer-new-p1", headers=payer).status_code == 405
    assert client.post("/fhir/Patient", json={}, headers=payer).status_code == 405
