"""Payer-to-Payer API: send a member's history to their new health plan (Phase 3).

We are the member's PREVIOUS payer. The NEW payer's backend calls us, using a
system token obtained exactly like a provider's (SMART Backend Services):

  1. POST /fhir/Patient/$member-match
         body: who the member is (as the new payer knows them), their old
         coverage (member ID with us), and the member's signed opt-in (Consent).
         -> we check the consent, find exactly one member, file the consent,
            and return our id for that member.

  2. GET /fhir/Patient/{id}/$everything     (and its paging links)
         -> the member's record, minus cost amounts. Allowed only while an
            active Consent on file names the calling payer as recipient.

The Consent lives in HAPI and is re-read on every data request, so withdrawing
it (status -> inactive) cuts access off immediately.
"""
import json
import time

from fastapi import Request
from fastapi.responses import JSONResponse

from .policy import (PolicyError, consent_refusal, filter_payer_bundle, match_member, owning_patient,
                     plan_payer_request, rewrite_urls, stored_consent)

FHIR_JSON = "application/fhir+json"
MAX_BODY_BYTES = 256 * 1024       # a $member-match request is three small resources
NO_MATCH = "No unique member match"


class P2PPages:
    """Which payer and member each $everything paging id belongs to (in memory)."""
    def __init__(self):
        self.pages: dict[str, tuple] = {}     # page id -> (client_id, patient_id)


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


def _today() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


async def handle(request: Request, path: str, claims: dict, client: dict, log: dict):
    """Entry point for any /fhir request made with another payer's system token."""
    audit = request.app.state.audit
    client_id, scope = claims.get("client_id"), claims.get("scope", "")
    log.update(client_id=client_id, scope=scope, grant="client_credentials", role="payer")
    try:
        plan = plan_payer_request(request.method, path, list(request.query_params.multi_items()), scope)
    except PolicyError as e:
        audit.record(**log, status=e.status, reason=e.message)
        return _outcome(e.status, e.message)

    try:
        if plan.kind == "member_match":
            return await _member_match(request, client_id, client, log)
        if plan.kind == "everything":
            return await _everything(request, plan.patient_id, f"Patient/{plan.patient_id}/$everything",
                                     list(plan.params), client_id, client, log)
        owner = request.app.state.p2p_pages.pages.get(plan.page_id)
        if not owner or owner[0] != client_id:
            audit.record(**log, status=404, reason="paging id does not belong to this payer")
            return _outcome(404, "Resource not found")
        return await _everything(request, owner[1], "", list(plan.params), client_id, client, log)
    except _Upstream as e:
        audit.record(**log, status=502, reason=str(e))
        return _outcome(502, "FHIR server is not reachable")


# ---------------------------------------------------------------- 1. $member-match

def _parameter(parameters: dict, name: str) -> dict:
    """The resource in the named part of a FHIR Parameters resource ({} if absent)."""
    for part in parameters.get("parameter") or []:
        if isinstance(part, dict) and part.get("name") == name and isinstance(part.get("resource"), dict):
            return part["resource"]
    return {}


async def _member_match(request: Request, client_id: str, client: dict, log: dict):
    s, audit = request.app.state.settings, request.app.state.audit

    raw = await request.body()
    try:
        body = json.loads(raw) if len(raw) <= MAX_BODY_BYTES else None
    except ValueError:
        body = None
    member, coverage, consent = (_parameter(body or {}, n) for n in ("MemberPatient", "CoverageToMatch", "Consent"))
    if not isinstance(body, dict) or body.get("resourceType") != "Parameters" or not (member and coverage and consent):
        audit.record(**log, status=400, reason="malformed $member-match request")
        return _outcome(400, "Send a Parameters resource with MemberPatient, CoverageToMatch and Consent")

    # Consent first. Without a valid opt-in naming the caller we don't even look
    # for the member, so this endpoint can't be used to test who is a member here.
    refusal = consent_refusal(consent, client.get("organization") or {}, s.organization, _today())
    if refusal:
        audit.record(**log, status=422, reason=f"consent refused: {refusal}")
        return _outcome(422, f"Consent not accepted: {refusal}")

    name = (member.get("name") or [{}])[0]
    r = await _hapi(request, "GET", f"{s.hapi_base_url}/Patient", params={
        "family": str(name.get("family", "")), "given": str((name.get("given") or [""])[0]),
        "birthdate": str(member.get("birthDate", "")), "_count": "20"})
    candidates = [e.get("resource") or {} for e in (r.json().get("entry") or [])] if r.status_code == 200 else []
    match = match_member(candidates, member, coverage)
    if not match:
        # Zero matches and several matches get the same answer.
        audit.record(**log, status=422, reason=f"no unique match among {len(candidates)} candidate(s)")
        return _outcome(422, NO_MATCH)
    patient_id = match["id"]

    # File the opt-in against our Patient. One consent per (payer, member): a new
    # match replaces the previous one instead of piling up duplicates.
    consent_id = f"p2p-{client_id}-{patient_id}"
    r = await _hapi(request, "PUT", f"{s.hapi_base_url}/Consent/{consent_id}",
                    json=stored_consent(consent, patient_id, consent_id))
    if r.status_code not in (200, 201):
        raise _Upstream(f"could not store consent ({r.status_code})")

    audit.record(**log, status=200, member=patient_id, consent=consent_id)
    return JSONResponse({"resourceType": "Parameters", "parameter": [
        {"name": "MemberIdentifier", "valueIdentifier": {"system": f"{s.fhir_base}/member-id", "value": patient_id}},
        {"name": "MemberId", "valueReference": {"reference": f"Patient/{patient_id}"}},
    ]}, media_type=FHIR_JSON)


# ---------------------------------------------------------------- 2. the member's data

async def _active_consent(request: Request, patient_id: str, client: dict) -> str | None:
    """Id of a Consent on file that lets this payer have this member's data today, if any."""
    s = request.app.state.settings
    r = await _hapi(request, "GET", f"{s.hapi_base_url}/Consent",
                    params={"patient": f"Patient/{patient_id}", "status": "active", "_count": "50"})
    if r.status_code != 200:
        return None
    for entry in r.json().get("entry") or []:
        consent = entry.get("resource") or {}
        # Trust nothing about the search: re-check the member and every consent rule here.
        if owning_patient(consent) == patient_id and not consent_refusal(
                consent, client.get("organization") or {}, s.organization, _today()):
            return consent.get("id")
    return None


async def _everything(request: Request, patient_id: str, upstream_path: str, params: list,
                      client_id: str, client: dict, log: dict):
    s, audit = request.app.state.settings, request.app.state.audit
    log.update(member=patient_id)

    consent_id = await _active_consent(request, patient_id, client)
    if not consent_id:
        # Unknown member, no consent, expired or withdrawn consent: all look the same.
        audit.record(**log, status=404, reason="no active consent for this payer and member")
        return _outcome(404, "Resource not found")
    log.update(consent=consent_id)

    url = s.hapi_base_url + (f"/{upstream_path}" if upstream_path else "")
    r = await _hapi(request, "GET", url, params=params)
    if r.status_code != 200:
        audit.record(**log, status=r.status_code, reason="upstream status")
        return _outcome(404 if r.status_code == 404 else 502, "Member record is not available")

    body, dropped = filter_payer_bundle(r.json(), patient_id)
    # Remember who the next-page links belong to, before pointing them at the gateway.
    for link in body.get("link") or []:
        page_id = link.get("url", "").partition("_getpages=")[2].partition("&")[0]
        if page_id:
            request.app.state.p2p_pages.pages[page_id] = (client_id, patient_id)
    body = rewrite_urls(body, s.hapi_base_url, s.fhir_base)
    audit.record(**log, status=200, entries=len(body.get("entry") or []), dropped=dropped)
    return JSONResponse(body, media_type=FHIR_JSON)
