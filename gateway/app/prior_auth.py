"""Prior Authorization API (Phase 4): check, document, submit, inquire.

Used by a PROVIDER's backend (role "provider", the same client and token as the
bulk export in Phase 2). The steps mirror the three Da Vinci guides:

  CRD  POST /cds-services/prior-auth-check   is prior authorization needed for this order?
  DTR  GET  /fhir/Questionnaire/{id}         what documentation does the payer want?
  PAS  POST /fhir/Claim/$submit              the request -> approved / denied / pended
       POST /fhir/Claim/$inquire             the current answer to an earlier request

The request (Claim) and the answer (ClaimResponse) are stored in HAPI against
the member, so the member sees them through the Patient Access API, and they
flow into provider bulk exports and payer-to-payer exchange automatically.

Access rules are in policy.py; the decision logic is in pa_rules.py.
"""
import datetime
import json
import secrets

import jwt
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from . import pa_rules
from .policy import (PolicyError, group_member_ids, owns_prior_auth, parse_inquiry_bundle, parse_preauth_bundle,
                     plan_prior_auth_request, stored_preauth_claim)

router = APIRouter()
FHIR_JSON = "application/fhir+json"
MAX_BODY_BYTES = 512 * 1024
HOOK_ID = "prior-auth-check"
# One answer for "no such member" and "not your member", so membership can't be probed.
NOT_ATTRIBUTED = "The patient is not an attributed member of this provider"


def _outcome(status: int, message: str) -> JSONResponse:
    code = {400: "invalid", 401: "login", 403: "forbidden", 404: "not-found", 405: "not-supported",
            422: "processing"}.get(status, "exception")
    return JSONResponse(
        {"resourceType": "OperationOutcome",
         "issue": [{"severity": "error", "code": code, "diagnostics": message}]},
        status_code=status, media_type=FHIR_JSON)


class _Upstream(Exception):
    """HAPI could not be reached or answered in a way we don't understand."""


async def _hapi(request: Request, method: str, url: str, **kwargs):
    try:
        return await request.app.state.http.request(method, url, headers={"Accept": FHIR_JSON}, **kwargs)
    except Exception:
        raise _Upstream("upstream unreachable")


async def _attributed_members(request: Request, client: dict) -> set:
    """Patient ids on this provider's attribution list(s), read fresh from HAPI."""
    members = set()
    for group_id in client.get("groups") or []:
        r = await _hapi(request, "GET", f"{request.app.state.settings.hapi_base_url}/Group/{group_id}")
        if r.status_code == 200:
            members |= group_member_ids(r.json())
    return members


async def _json_body(request: Request):
    raw = await request.body()
    try:
        return json.loads(raw) if len(raw) <= MAX_BODY_BYTES else None
    except ValueError:
        return None


# ---------------------------------------------------------------- /fhir entry point

async def handle(request: Request, path: str, claims: dict, client: dict, log: dict):
    """Any prior authorization request under /fhir made with a provider's system token."""
    audit = request.app.state.audit
    client_id, scope = claims.get("client_id"), claims.get("scope", "")
    if client.get("role", "provider") != "provider" or not client:
        audit.record(**log, status=401, reason="not a registered provider client")
        return _outcome(401, "Invalid or expired token")
    log.update(client_id=client_id, scope=scope, grant="client_credentials", api="prior-auth")
    try:
        kind = plan_prior_auth_request(request.method, path, list(request.query_params.multi_items()), scope)
        if kind == "questionnaire":
            resource = pa_rules.questionnaire(path.split("/")[-1])
            if not resource:
                raise PolicyError(404, "Resource not found")
            audit.record(**log, status=200)
            return JSONResponse(resource, media_type=FHIR_JSON)
        # Both operations need to know which organisation is asking.
        if not (client.get("organization") or {}).get("value"):
            raise PolicyError(403, "This client is not set up to request prior authorization")
        if kind == "submit":
            return await _submit(request, client, log)
        return await _inquire(request, client, log)
    except PolicyError as e:
        audit.record(**log, status=e.status, reason=e.message)
        return _outcome(e.status, e.message)
    except _Upstream as e:
        audit.record(**log, status=502, reason=str(e))
        return _outcome(502, "FHIR server is not reachable")


# ---------------------------------------------------------------- PAS: submit

async def _submit(request: Request, client: dict, log: dict):
    s, audit = request.app.state.settings, request.app.state.audit
    claim, questionnaire_response, patient_id = parse_preauth_bundle(await _json_body(request))

    # A provider may only ask on behalf of members on its own attribution list.
    if patient_id not in await _attributed_members(request, client):
        raise PolicyError(422, NOT_ATTRIBUTED)

    now = datetime.datetime.now(datetime.timezone.utc)
    suffix = secrets.token_hex(6)
    stored = stored_preauth_claim(claim, f"pa-{suffix}", patient_id, client["organization"], s.organization,
                                  now.isoformat(timespec="seconds"))
    service_code, rule = pa_rules.find_rule(stored["item"][0]["productOrService"])
    if rule:
        # Record the service under OUR name for it, so the member sees plain words, not a code.
        stored["item"][0]["productOrService"] = {
            "coding": [{"system": pa_rules.SERVICE_SYSTEM, "code": service_code, "display": rule["display"]}]}
    decision = pa_rules.decide(rule, questionnaire_response)
    today = now.date()
    response = pa_rules.claim_response(suffix, stored, decision, today.isoformat(),
                                       (today + datetime.timedelta(days=pa_rules.APPROVAL_DAYS)).isoformat(),
                                       s.organization)

    for resource in (stored, response):
        r = await _hapi(request, "PUT", f"{s.hapi_base_url}/{resource['resourceType']}/{resource['id']}", json=resource)
        if r.status_code not in (200, 201):
            raise _Upstream(f"could not store {resource['resourceType']} ({r.status_code})")

    priority = stored["priority"]["coding"][0]["code"]
    log.update(member=patient_id, prior_auth=stored["id"], service=service_code, decision=decision.action,
               priority=priority)
    if decision.action == pa_rules.PENDED:
        # The clock CMS measures: 72 hours for expedited requests, 7 days for standard ones.
        due = now + datetime.timedelta(hours=pa_rules.DECISION_HOURS[priority])
        log.update(decision_due=due.isoformat(timespec="seconds"))
    audit.record(**log, status=200)
    return JSONResponse({"resourceType": "Bundle", "type": "collection", "entry": [{"resource": response}]},
                        media_type=FHIR_JSON)


# ---------------------------------------------------------------- PAS: inquire

async def _inquire(request: Request, client: dict, log: dict):
    s, audit = request.app.state.settings, request.app.state.audit
    claim_id = parse_inquiry_bundle(await _json_body(request))
    log.update(prior_auth=claim_id)

    r = await _hapi(request, "GET", f"{s.hapi_base_url}/Claim/{claim_id}")
    claim = r.json() if r.status_code == 200 else {}
    # Another provider's request, an ordinary claim, and a made-up id all look the same.
    if not owns_prior_auth(claim, client["organization"]) or not claim_id.startswith("pa-"):
        raise PolicyError(404, "Resource not found")
    r = await _hapi(request, "GET", f"{s.hapi_base_url}/ClaimResponse/par-{claim_id[3:]}")
    if r.status_code != 200:
        raise PolicyError(404, "Resource not found")
    response = r.json()
    # Defense in depth: the answer must be about the same member and the same request.
    if (response.get("patient") != claim.get("patient")
            or (response.get("request") or {}).get("reference") != f"Claim/{claim_id}"):
        raise PolicyError(404, "Resource not found")

    audit.record(**log, status=200, decision=pa_rules.review_action(response))
    return JSONResponse({"resourceType": "Bundle", "type": "collection", "entry": [{"resource": response}]},
                        media_type=FHIR_JSON)


# ---------------------------------------------------------------- CRD: CDS Hooks

@router.get("/cds-services")
async def cds_discovery():
    """CDS Hooks discovery: tells an EHR which decision-support services we offer (public)."""
    return {"services": [{
        "hook": "order-sign", "id": HOOK_ID, "title": "Prior authorization check",
        "description": "Tells the ordering provider whether the payer requires prior authorization "
                       "for the drafted orders, and which documentation to send."}]}


@router.post(f"/cds-services/{HOOK_ID}")
async def cds_prior_auth_check(request: Request):
    """Coverage requirements discovery: one card per drafted order."""
    s, audit = request.app.state.settings, request.app.state.audit
    log = {"event": "cds_request", "hook": HOOK_ID}

    # Same bearer system token as the FHIR API; provider clients only.
    auth = request.headers.get("authorization", "")
    try:
        claims = request.app.state.signer.verify(auth[7:].strip(), audience=s.fhir_base, issuer=s.issuer) \
            if auth.lower().startswith("bearer ") else {}
    except jwt.PyJWTError:
        claims = {}
    client = s.backend_clients.get(claims.get("client_id")) or {}
    if not claims or claims.get("patient") or client.get("role", "") != "provider":
        audit.record(**log, status=401, reason="a provider system token is required")
        return JSONResponse({"error": "A provider system token is required"}, status_code=401)
    log.update(client_id=claims["client_id"])

    body = await _json_body(request)
    context = (body or {}).get("context") if isinstance(body, dict) else None
    if not isinstance(context, dict) or body.get("hook") != "order-sign":
        audit.record(**log, status=400, reason="not an order-sign hook request")
        return JSONResponse({"error": "Send an order-sign hook request"}, status_code=400)

    try:
        attributed = await _attributed_members(request, client)
    except _Upstream:
        audit.record(**log, status=502, reason="upstream unreachable")
        return JSONResponse({"error": "FHIR server is not reachable"}, status_code=502)
    patient_id = str(context.get("patientId", "")).removeprefix("Patient/")
    if patient_id not in attributed:
        # No cards, and nothing that says whether this person is a member at all.
        audit.record(**log, status=200, cards=0, reason="patient not attributed to this provider")
        return {"cards": []}

    cards = []
    for entry in (context.get("draftOrders") or {}).get("entry") or []:
        order = (entry or {}).get("resource") or {}
        code, rule = pa_rules.find_rule(order.get("code"))
        card = {"source": {"label": "Demo Health Plan"}, "indicator": "info"}
        if rule is None:
            card["summary"] = f"No automated coverage rule for {code or 'this order'}"
            card["detail"] = "A prior authorization request for it would go to manual review."
        elif rule["required"]:
            card.update(indicator="warning", summary=f"Prior authorization required: {rule['display']}",
                        detail=f"Send a prior authorization request with a completed Questionnaire/{rule['questionnaire']}.",
                        links=[{"label": "Documentation requirements", "type": "absolute",
                                "url": f"{s.fhir_base}/Questionnaire/{rule['questionnaire']}"}])
        else:
            card["summary"] = f"No prior authorization required: {rule['display']}"
        cards.append(card)
    audit.record(**log, status=200, member=patient_id, cards=len(cards))
    return {"cards": cards}
