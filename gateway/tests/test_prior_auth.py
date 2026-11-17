"""Prior Authorization API tests: coverage check, documentation, submit, inquire."""
import json
import time
import uuid

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from app import pa_rules
from app.config import Settings
from app.main import create_app
from app.pa_rules import APPROVED, DENIED, PENDED, RULES, SERVICE_SYSTEM
from app.policy import (EXPORT_TYPES, PolicyError, is_prior_auth_path, owns_prior_auth, parse_inquiry_bundle,
                        parse_preauth_bundle, plan_prior_auth_request, redact_financials, resource_visible,
                        stored_preauth_claim)

HAPI = "http://hapi:8080/fhir"
NPI = "http://hl7.org/fhir/sid/us-npi"
US, PROV_A, PROV_B = ({"system": NPI, "value": v} for v in ("1111111111", "4444444444", "5555555555"))
SCOPE = "system/*.read system/Claim.c"


def _qr(questionnaire="pa-mri-brain", **answer_values):
    key = lambda v: "valueBoolean" if isinstance(v, bool) else "valueInteger"
    return {"resourceType": "QuestionnaireResponse", "status": "completed",
            "questionnaire": f"http://testserver/fhir/Questionnaire/{questionnaire}",
            "item": [{"linkId": k.replace("_", "-"), "answer": [{key(v): v}]} for k, v in answer_values.items()]}


def _claim(code="MRI-BRAIN", patient="p1", **overrides):
    claim = {"resourceType": "Claim", "use": "preauthorization", "status": "active",
             "patient": {"reference": f"Patient/{patient}"},
             "provider": {"identifier": {"system": NPI, "value": "9999999999"}},     # a lie; must be ignored
             "insurer": {"identifier": {"system": NPI, "value": "0000000000"}},
             "item": [{"sequence": 1, "productOrService": {"coding": [{"system": SERVICE_SYSTEM, "code": code}]},
                       "net": {"value": 5000}}]}
    claim.update(overrides)
    return claim


def _bundle(*resources):
    return {"resourceType": "Bundle", "type": "collection", "entry": [{"resource": r} for r in resources]}


# ---------------------------------------------------------------- decision rules (pa_rules.py)

MRI = RULES["MRI-BRAIN"]


def test_decisions():
    ok = _qr(symptom_weeks=8, conservative_therapy=True)
    assert pa_rules.decide(MRI, ok).action == APPROVED
    assert pa_rules.decide(RULES["PHYSICAL-THERAPY"], None).action == APPROVED          # not required at all
    assert pa_rules.decide(None, ok).action == PENDED                                   # no rule: a person decides

    # No documentation, partial documentation, or answers to a different questionnaire: pended, saying what is missing.
    for qr in (None, _qr(symptom_weeks=8), _qr("pa-knee-replacement", symptom_weeks=8, conservative_therapy=True)):
        d = pa_rules.decide(MRI, qr)
        assert d.action == PENDED and "Questionnaire/pa-mri-brain" in d.reason
    assert "conservative-therapy" in pa_rules.decide(MRI, _qr(symptom_weeks=8)).reason

    # A denial always carries the specific reason(s).
    d = pa_rules.decide(MRI, _qr(symptom_weeks=2, conservative_therapy=True))
    assert d.action == DENIED and d.reason == "Medical necessity criteria not met: symptoms have lasted less than 6 weeks"
    d = pa_rules.decide(MRI, _qr(symptom_weeks=2, conservative_therapy=False))
    assert "less than 6 weeks" in d.reason and "has not been tried" in d.reason
    assert pa_rules.decide(MRI, _qr(symptom_weeks=6, conservative_therapy=True)).action == APPROVED   # boundary
    # Wrong answer types never count as meeting a criterion.
    assert pa_rules.decide(MRI, _qr(symptom_weeks=True, conservative_therapy=True)).action == DENIED
    assert pa_rules.decide(MRI, _qr(symptom_weeks=8, conservative_therapy=1)).action == DENIED


def test_rule_lookup_and_questionnaire():
    assert pa_rules.find_rule({"coding": [{"system": SERVICE_SYSTEM, "code": "MRI-BRAIN"}]}) == ("MRI-BRAIN", MRI)
    assert pa_rules.find_rule({"coding": [{"system": "http://other", "code": "MRI-BRAIN"}]}) == ("MRI-BRAIN", None)
    assert pa_rules.find_rule({}) == ("", None)
    q = pa_rules.questionnaire("pa-mri-brain")
    assert [i["linkId"] for i in q["item"]] == ["symptom-weeks", "conservative-therapy"] and all(i["required"] for i in q["item"])
    assert pa_rules.questionnaire("nope") is None
    # Every rule that requires prior authorization has documentation and criteria that line up.
    for rule in RULES.values():
        if rule["required"]:
            links = {q["linkId"] for q in rule["questions"]}
            assert pa_rules.questionnaire(rule["questionnaire"]) and {c["linkId"] for c in rule["criteria"]} <= links


def test_claim_response_shape():
    claim = stored_preauth_claim(_claim(), "pa-abc123", "p1", PROV_A, US, "2026-01-01T00:00:00+00:00")
    approved = pa_rules.claim_response("abc123", claim, pa_rules.Decision(APPROVED, "ok"), "2026-01-01", "2026-04-01", US)
    assert approved["outcome"] == "complete" and approved["preAuthRef"] == "PA-ABC123"
    assert approved["preAuthPeriod"] == {"start": "2026-01-01", "end": "2026-04-01"}
    assert approved["request"] == {"reference": "Claim/pa-abc123"} and approved["patient"] == {"reference": "Patient/p1"}
    assert pa_rules.review_action(approved) == APPROVED
    for action, outcome in ((DENIED, "complete"), (PENDED, "queued")):
        r = pa_rules.claim_response("abc123", claim, pa_rules.Decision(action, "because"), "2026-01-01", "2026-04-01", US)
        assert r["outcome"] == outcome and "preAuthRef" not in r and "preAuthPeriod" not in r
        assert "because" in r["disposition"] and pa_rules.review_action(r) == action


# ---------------------------------------------------------------- access rules (policy.py)

@pytest.mark.parametrize("method,path,params,scope,expected", [
    ("POST", "Claim/$submit", [], SCOPE, "submit"),
    ("POST", "Claim/$inquire", [], SCOPE, "inquire"),
    ("GET", "Questionnaire/pa-mri-brain", [], "system/*.read", "questionnaire"),
    ("POST", "Claim/$submit", [], "system/*.read", 403),             # read scopes can't create
    ("POST", "Claim/$submit", [], "system/Claim.rs", 403),
    ("POST", "Claim/$submit", [], "patient/Claim.c", 403),            # member scopes never count
    ("POST", "Claim/$inquire", [], "system/Claim.c", 403),            # create-only can't read answers
    ("GET", "Claim/$submit", [], SCOPE, 405),
    ("PUT", "Claim/$submit", [], SCOPE, 405),
    ("POST", "Questionnaire/pa-mri-brain", [], SCOPE, 405),
    ("DELETE", "Questionnaire/pa-mri-brain", [], SCOPE, 405),
    ("POST", "Claim/$submit", [("patient", "p2")], SCOPE, 400),
    ("POST", "Claim", [], SCOPE, 403),                                # a plain write is not a PA request
    ("POST", "ClaimResponse/par-1", [], SCOPE, 403),
])
def test_prior_auth_request_planning(method, path, params, scope, expected):
    if isinstance(expected, str):
        assert plan_prior_auth_request(method, path, params, scope) == expected
    else:
        with pytest.raises(PolicyError) as e:
            plan_prior_auth_request(method, path, params, scope)
        assert e.value.status == expected


def test_prior_auth_paths_are_exact():
    assert is_prior_auth_path("Claim/$submit") and is_prior_auth_path("Claim/$inquire") and is_prior_auth_path("Questionnaire/x")
    for path in ("Claim", "Claim/pa-1", "Claim/$export", "ClaimResponse/par-1", "Patient/$submit", "Claim/$submit/x", ""):
        assert not is_prior_auth_path(path), path


def test_submit_bundle_validation():
    claim, qr, patient_id = parse_preauth_bundle(_bundle(_claim(), _qr(symptom_weeks=8)))
    assert patient_id == "p1" and qr["resourceType"] == "QuestionnaireResponse"
    bad = [
        {"resourceType": "Claim"}, None, "text", _bundle(),
        _bundle(_claim(), _claim()),                                    # two claims
        _bundle(_claim(use="claim")),                                   # an ordinary claim is not a PA request
        _bundle({**_claim(), "patient": {}}),                           # no patient
        _bundle({**_claim(), "patient": {"reference": "Group/g1"}}),    # not a Patient reference
        _bundle(_claim(item=[])),
        _bundle(_claim(item=[{"sequence": 1}])),
        _bundle(_claim(item=[_claim()["item"][0], _claim()["item"][0]])),
        _bundle(_claim(), _qr(), _qr()),
    ]
    for bundle in bad:
        with pytest.raises(PolicyError) as e:
            parse_preauth_bundle(bundle)
        assert e.value.status == 400
    assert parse_inquiry_bundle(_bundle({"resourceType": "Claim", "identifier": [{"value": "pa-abc"}]})) == "pa-abc"
    for bundle in (_bundle(), _bundle({"resourceType": "Claim"}), _bundle({"resourceType": "Claim", "identifier": [{"value": "a/b"}]})):
        with pytest.raises(PolicyError):
            parse_inquiry_bundle(bundle)


def test_stored_claim_is_rebuilt_not_copied():
    stored = stored_preauth_claim(_claim(priority={"coding": [{"code": "stat"}]}, extra="x"), "pa-1", "p1", PROV_A, US, "now")
    assert stored["provider"] == {"identifier": PROV_A} and stored["insurer"] == {"identifier": US}    # never the caller's values
    assert "extra" not in stored and "net" not in stored["item"][0]
    assert stored["priority"]["coding"][0]["code"] == "stat" and stored["use"] == "preauthorization"
    assert stored_preauth_claim(_claim(), "pa-1", "p1", PROV_A, US, "now")["priority"]["coding"][0]["code"] == "normal"
    assert owns_prior_auth(stored, PROV_A) and not owns_prior_auth(stored, PROV_B) and not owns_prior_auth(stored, {})
    assert not owns_prior_auth({**stored, "use": "claim"}, PROV_A)            # ordinary claims are never "owned"


def test_claim_response_visibility_and_redaction():
    response = {"resourceType": "ClaimResponse", "patient": {"reference": "Patient/p1"}, "payment": {"amount": {"value": 1}},
                "total": [{}], "item": [{"itemSequence": 1, "adjudication": [
                    {"category": {"text": "c"}, "reason": {"text": "approved"}, "amount": {"value": 9}}]}]}
    assert resource_visible(response, "p1") and not resource_visible(response, "p2")     # members see only their own
    assert "ClaimResponse" in EXPORT_TYPES                                               # providers get them in bulk
    out = redact_financials(response)
    # Money goes, the decision stays.
    assert "payment" not in out and "total" not in out
    assert out["item"][0]["adjudication"] == [{"category": {"text": "c"}, "reason": {"text": "approved"}}]


# ---------------------------------------------------------------- fake HAPI + fixtures

class FakeHapi:
    """Group g1 = {p1, p2} (provider-a). Group g2 = {p3} (provider-b). Stores what is PUT."""
    def __init__(self):
        self.calls, self.store = [], {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path.removeprefix("/fhir").lstrip("/")
        groups = {"Group/g1": ["p1", "p2"], "Group/g2": ["p3"]}
        if path in groups:
            return httpx.Response(200, json={"resourceType": "Group", "member": [
                {"entity": {"reference": f"Patient/{p}"}} for p in groups[path]]})
        if request.method == "PUT":
            self.store[path] = json.loads(request.content)
            return httpx.Response(201, json={})
        if path in self.store:
            return httpx.Response(200, json=self.store[path])
        return httpx.Response(404, json={"resourceType": "OperationOutcome", "issue": []})


def _keypair(kid):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, {"keys": [{**json.loads(RSAAlgorithm.to_jwk(private.public_key())), "kid": kid}]}


KEYS = {name: _keypair(name) for name in ("provider-a", "provider-b", "provider-readonly", "payer-x")}


@pytest.fixture
def env(tmp_path):
    hapi, audit_path = FakeHapi(), tmp_path / "audit.jsonl"
    both = ["system/*.read", "system/Claim.c"]
    settings = Settings(
        public_base_url="http://testserver", hapi_base_url=HAPI, key_path=str(tmp_path / "key.pem"),
        audit_path=str(audit_path), demo_password="demo", admin_key="k", organization=US,
        backend_clients={
            "provider-a": {"role": "provider", "jwks": KEYS["provider-a"][1], "scopes": both, "groups": ["g1"], "organization": PROV_A},
            "provider-b": {"role": "provider", "jwks": KEYS["provider-b"][1], "scopes": both, "groups": ["g2"], "organization": PROV_B},
            "provider-readonly": {"role": "provider", "jwks": KEYS["provider-readonly"][1], "scopes": ["system/*.read"],
                                  "groups": ["g1"], "organization": PROV_A},
            "payer-x": {"role": "payer", "jwks": KEYS["payer-x"][1], "scopes": both, "organization": {"system": NPI, "value": "6"}},
        })
    with TestClient(create_app(settings, transport=httpx.MockTransport(hapi))) as client:
        yield client, hapi, audit_path


def _token(client, who="provider-a", scope=SCOPE):
    now = int(time.time())
    assertion = jwt.encode({"iss": who, "sub": who, "aud": "http://testserver/auth/token", "exp": now + 120,
                            "jti": uuid.uuid4().hex}, KEYS[who][0], algorithm="RS384", headers={"kid": who})
    r = client.post("/auth/token", data={
        "grant_type": "client_credentials", "scope": scope, "client_assertion": assertion,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _member_token(client, patient="p1"):
    s, now = client.app.state.settings, int(time.time())
    return {"Authorization": "Bearer " + client.app.state.signer.sign({
        "iss": s.issuer, "aud": s.fhir_base, "sub": f"member-{patient}", "client_id": "member-app",
        "patient": patient, "scope": "patient/*.read", "iat": now, "exp": now + 60})}


def _submit(client, auth, *resources):
    return client.post("/fhir/Claim/$submit", json=_bundle(*resources), headers=auth)


def _response(r):
    assert r.status_code == 200, r.text
    return r.json()["entry"][0]["resource"]


def _audit(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---------------------------------------------------------------- the flow

def test_submit_approved_denied_pended(env):
    client, hapi, audit_path = env
    auth = _token(client)

    approved = _response(_submit(client, auth, _claim(), _qr(symptom_weeks=8, conservative_therapy=True)))
    assert approved["outcome"] == "complete" and approved["preAuthRef"].startswith("PA-")
    claim_id = approved["request"]["reference"].split("/")[1]
    stored = hapi.store[f"Claim/{claim_id}"]
    # What is on file names the provider from the TOKEN and us as insurer, whatever the caller wrote.
    assert stored["provider"] == {"identifier": PROV_A} and stored["insurer"] == {"identifier": US}
    assert stored["patient"] == {"reference": "Patient/p1"} and "net" not in stored["item"][0]
    assert hapi.store[f"ClaimResponse/par-{claim_id[3:]}"]["preAuthRef"] == approved["preAuthRef"]
    assert _audit(audit_path)[-1]["decision"] == "approved" and _audit(audit_path)[-1]["member"] == "p1"

    denied = _response(_submit(client, auth, _claim(), _qr(symptom_weeks=1, conservative_therapy=True)))
    assert denied["outcome"] == "complete" and "preAuthRef" not in denied
    assert "symptoms have lasted less than 6 weeks" in denied["disposition"]

    pended = _response(_submit(client, auth, _claim(priority={"coding": [{"code": "stat"}]})))
    assert pended["outcome"] == "queued" and "Additional documentation" in pended["disposition"]
    last = _audit(audit_path)[-1]
    assert last["decision"] == "pended" and last["priority"] == "stat" and "decision_due" in last

    assert _response(_submit(client, auth, _claim("PHYSICAL-THERAPY")))["preAuthRef"]        # nothing to authorize
    assert _response(_submit(client, auth, _claim("SOMETHING-ELSE")))["outcome"] == "queued"  # manual review

    m = client.get("/admin/metrics", headers={"X-Admin-Key": "k"}).json()
    assert m["prior_auth_decisions_at_submission"] == {"approved": 2, "denied": 1, "pended": 2}


def test_only_for_attributed_members(env):
    client, hapi, _ = env
    a, b = _token(client), _token(client, "provider-b")
    docs = _qr(symptom_weeks=8, conservative_therapy=True)
    # p3 is provider-b's member, "ghost" doesn't exist: provider-a gets the identical refusal for both.
    not_mine, nobody = _submit(client, a, _claim(patient="p3"), docs), _submit(client, a, _claim(patient="ghost"), docs)
    assert not_mine.status_code == nobody.status_code == 422 and not_mine.json() == nobody.json()
    assert _submit(client, b, _claim(patient="p1"), docs).status_code == 422
    assert not [k for k in hapi.store if k.startswith("Claim")]              # nothing was written
    assert _submit(client, b, _claim(patient="p3"), docs).status_code == 200


def test_inquire_is_limited_to_own_requests(env):
    client, hapi, _ = env
    a, b = _token(client), _token(client, "provider-b")
    pended = _response(_submit(client, a, _claim()))
    claim_id = pended["request"]["reference"].split("/")[1]
    ask = lambda auth, cid=claim_id: client.post(
        "/fhir/Claim/$inquire", json=_bundle({"resourceType": "Claim", "identifier": [{"value": cid}]}), headers=auth)

    assert _response(ask(a))["outcome"] == "queued"
    # A reviewer at the payer decides; the provider's next inquiry sees it.
    hapi.store[f"ClaimResponse/par-{claim_id[3:]}"]["outcome"] = "complete"
    assert _response(ask(a))["outcome"] == "complete"

    # Another provider, a made-up id, and an ordinary (non prior-auth) claim are all "not found".
    hapi.store["Claim/eob-claim-1"] = {"resourceType": "Claim", "use": "claim", "provider": {"identifier": PROV_A}}
    for r in (ask(b), ask(a, "pa-doesnotexist"), ask(a, "eob-claim-1")):
        assert r.status_code == 404
    # If the stored answer points at a different member or request, it is not returned.
    hapi.store[f"ClaimResponse/par-{claim_id[3:]}"]["patient"] = {"reference": "Patient/p2"}
    assert ask(a).status_code == 404


def test_submit_refusals_and_roles(env):
    client, hapi, _ = env
    a, member = _token(client), _member_token(client)
    docs = _qr(symptom_weeks=8, conservative_therapy=True)

    assert client.post("/fhir/Claim/$submit", json=_bundle(_claim(), docs)).status_code == 401                 # no token
    assert _submit(client, _token(client, scope="system/*.read"), _claim(), docs).status_code == 403            # didn't ask for create
    assert _submit(client, _token(client, "provider-readonly", "system/*.read"), _claim(), docs).status_code == 403
    assert _submit(client, member, _claim(), docs).status_code == 405                                           # members can't write
    assert _submit(client, _token(client, "payer-x"), _claim(), docs).status_code == 405                        # nor can other payers
    assert client.post("/fhir/Claim/$submit", content=b"not json", headers=a).status_code == 400
    assert client.post("/fhir/Claim/$submit", content=b" " * 600_000, headers=a).status_code == 400
    assert _submit(client, a, _claim(use="claim"), docs).status_code == 400
    # Prior auth did not open any other write for providers.
    for method, path in (("post", "Claim"), ("put", "Claim/pa-1"), ("delete", "Claim/pa-1"), ("post", "ClaimResponse"),
                         ("put", "ClaimResponse/par-1"), ("post", "Patient"), ("put", "Group/g1")):
        assert getattr(client, method)(f"/fhir/{path}", headers=a, **({} if method == "delete" else {"json": {}})).status_code == 405, path
    assert hapi.store == {}


def test_questionnaire_and_member_view(env):
    client, hapi, _ = env
    a, member = _token(client), _member_token(client)
    q = client.get("/fhir/Questionnaire/pa-mri-brain", headers=a)
    assert q.status_code == 200 and q.json()["resourceType"] == "Questionnaire"
    assert client.get("/fhir/Questionnaire/unknown", headers=a).status_code == 404
    assert client.get("/fhir/Questionnaire/pa-mri-brain").status_code == 401
    assert client.get("/fhir/Questionnaire/pa-mri-brain", headers=member).status_code == 403    # not part of the member API

    # The member reads their own decision through the Patient Access API, denial reason included.
    denied = _response(_submit(client, a, _claim(), _qr(symptom_weeks=1, conservative_therapy=False)))
    r = client.get(f"/fhir/ClaimResponse/{denied['id']}", headers=member)
    assert r.status_code == 200 and "conservative therapy has not been tried" in r.json()["disposition"]
    assert client.get(f"/fhir/ClaimResponse/{denied['id']}", headers=_member_token(client, "p2")).status_code == 404


def test_cds_hook_coverage_check(env):
    client, _, audit_path = env
    a = _token(client)
    assert [s["id"] for s in client.get("/cds-services").json()["services"]] == ["prior-auth-check"]

    def hook(patient="p1", codes=("MRI-BRAIN", "PHYSICAL-THERAPY", "OTHER"), headers=a, **body):
        orders = [{"resource": {"resourceType": "ServiceRequest", "code": {"coding": [{"system": SERVICE_SYSTEM, "code": c}]}}} for c in codes]
        payload = {"hook": "order-sign", "hookInstance": "h1",
                   "context": {"patientId": patient, "draftOrders": {"resourceType": "Bundle", "entry": orders}}}
        payload.update(body)
        return client.post("/cds-services/prior-auth-check", json=payload, headers=headers)

    cards = hook().json()["cards"]
    assert cards[0]["indicator"] == "warning" and cards[0]["summary"] == "Prior authorization required: MRI of the brain"
    assert cards[0]["links"][0]["url"] == "http://testserver/fhir/Questionnaire/pa-mri-brain"
    assert cards[1]["summary"].startswith("No prior authorization required") and "manual review" in cards[2]["detail"]

    # Not this provider's member, or nobody at all: the same empty answer.
    assert hook(patient="p3").json() == hook(patient="ghost").json() == {"cards": []}
    assert _audit(audit_path)[-1]["reason"] == "patient not attributed to this provider"
    # Only provider system tokens may ask.
    assert hook(headers={}).status_code == 401
    assert hook(headers=_member_token(client)).status_code == 401
    assert hook(headers=_token(client, "payer-x")).status_code == 401
    assert hook(headers={"Authorization": "Bearer garbage"}).status_code == 401
    assert hook(hook="patient-view").status_code == 400
