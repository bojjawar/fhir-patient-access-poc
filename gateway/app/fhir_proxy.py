"""The protected FHIR endpoint: check the token, apply policy, call HAPI, filter."""
import jwt
from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse, Response

from . import bulk, p2p, prior_auth
from .policy import PolicyError, is_prior_auth_path, filter_bundle, plan_request, resource_visible, rewrite_urls

router = APIRouter()
FHIR_JSON = "application/fhir+json"


def outcome(status: int, message: str, headers: dict | None = None) -> JSONResponse:
    code = {400: "invalid", 401: "login", 403: "forbidden", 404: "not-found", 405: "not-supported"}.get(status, "exception")
    return JSONResponse(
        {"resourceType": "OperationOutcome",
         "issue": [{"severity": "error", "code": code, "diagnostics": message}]},
        status_code=status, media_type=FHIR_JSON, headers=headers)


@router.get("/fhir/metadata")
async def metadata(request: Request):
    """CapabilityStatement from HAPI, advertising SMART security."""
    s = request.app.state.settings
    try:
        r = await request.app.state.http.get(f"{s.hapi_base_url}/metadata", headers={"Accept": FHIR_JSON})
        cs = r.json()
    except Exception:
        return outcome(502, "FHIR server is not reachable")
    for rest in cs.get("rest") or []:
        rest["security"] = {
            "service": [{"coding": [{
                "system": "http://terminology.hl7.org/CodeSystem/restful-security-service",
                "code": "SMART-on-FHIR"}]}],
            "extension": [{
                "url": "http://fhir-registry.smarthealthit.org/StructureDefinition/oauth-uris",
                "extension": [
                    {"url": "authorize", "valueUri": f"{s.issuer}/authorize"},
                    {"url": "token", "valueUri": f"{s.issuer}/token"}]}]}
    return JSONResponse(cs, media_type=FHIR_JSON)


@router.get("/fhir")
async def fhir_root(request: Request):
    return await _handle(request, "")


@router.api_route("/fhir/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def fhir_any(request: Request, path: str):
    return await _handle(request, path)


async def _handle(request: Request, path: str):
    s, audit = request.app.state.settings, request.app.state.audit
    log = {"event": "fhir_request", "method": request.method, "path": path}

    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        audit.record(**log, status=401, reason="missing token")
        return outcome(401, "Bearer token required", {"WWW-Authenticate": 'Bearer realm="fhir"'})
    try:
        claims = request.app.state.signer.verify(auth[7:].strip(), audience=s.fhir_base, issuer=s.issuer)
        patient, scope = claims.get("patient"), claims["scope"]
    except (jwt.PyJWTError, KeyError) as e:
        audit.record(**log, status=401, reason=f"invalid token: {type(e).__name__}")
        return outcome(401, "Invalid or expired token",
                       {"WWW-Authenticate": 'Bearer realm="fhir", error="invalid_token"'})

    # Two kinds of token reach this endpoint, and they never mix:
    #   * member token (has a `patient` claim): everything below, pinned to that member
    #   * system token (no `patient` claim): what it may do depends on the registered
    #     client's role. A provider gets bulk export only (bulk.py); another payer
    #     gets $member-match and consent-gated member data only (p2p.py).
    if not patient:
        client = s.backend_clients.get(claims.get("client_id")) or {}
        if client.get("role") == "payer":
            return await p2p.handle(request, path, claims, client, log)
        # A provider's token: the Prior Authorization paths go to prior_auth.py,
        # everything else is treated as (and limited to) bulk export.
        if client and is_prior_auth_path(path):
            return await prior_auth.handle(request, path, claims, client, log)
        return await bulk.handle(request, path, claims, log)

    log.update(client_id=claims.get("client_id"), patient=patient, scope=scope)
    try:
        plan = plan_request(request.method, path, list(request.query_params.multi_items()), patient, scope)
    except PolicyError as e:
        audit.record(**log, status=e.status, reason=e.message)
        return outcome(e.status, e.message)

    url = s.hapi_base_url + (f"/{plan.path}" if plan.path else "")
    try:
        r = await request.app.state.http.get(url, params=plan.params, headers={"Accept": FHIR_JSON})
    except Exception:
        audit.record(**log, status=502, reason="upstream unreachable")
        return outcome(502, "FHIR server is not reachable")

    if r.status_code != 200:
        audit.record(**log, status=r.status_code, reason="upstream status")
        return Response(r.content, status_code=r.status_code, media_type=FHIR_JSON)

    body = r.json()
    dropped = 0
    if plan.check == "single":
        if not resource_visible(body, patient):
            audit.record(**log, status=404, reason="outside member compartment")
            return outcome(404, "Resource not found")
    else:
        body, dropped = filter_bundle(body, patient)
    body = rewrite_urls(body, s.hapi_base_url, s.fhir_base)
    audit.record(**log, status=200, entries=len(body.get("entry") or []), dropped=dropped)
    return JSONResponse(body, media_type=FHIR_JSON)


@router.get("/admin/metrics")
async def metrics(request: Request, x_admin_key: str = Header(default="")):
    """Patient Access usage summary from the audit log (unique members per app, calls)."""
    if x_admin_key != request.app.state.settings.admin_key:
        return JSONResponse({"error": "admin key required (X-Admin-Key)"}, status_code=401)
    return request.app.state.audit.summary()
