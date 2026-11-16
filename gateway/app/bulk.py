"""Provider Access API: bulk export of a provider's attributed members (Phase 2).

Implements the three steps of the FHIR Bulk Data flow, for system tokens only:

  1. kick-off   GET /fhir/Group/{id}/$export            -> 202 + Content-Location
  2. status     GET /fhir/$export-poll-status?_jobId=   -> 202 (working) or 200 (manifest)
  3. download   GET /fhir/Binary/{id}                   -> NDJSON, one resource per line

HAPI does the actual export. The gateway's job is the same as for members:
decide what is allowed (policy.py), remember which client owns which job, and
check every line of every file again before it leaves.
"""
import json
from dataclasses import dataclass, field

from fastapi import Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from .policy import (FINANCIAL_TYPES, PolicyError, export_line_visible, group_member_ids, plan_system_request,
                     redact_financials)

FHIR_JSON = "application/fhir+json"
NDJSON = "application/fhir+ndjson"
POLL_SECONDS = "5"      # what we tell clients to wait between status checks


@dataclass
class ExportJob:
    client_id: str                  # only this client may poll or download
    group_id: str
    members: set                    # patient ids attributed at kick-off time
    types: tuple                    # resource types this export may contain
    files: dict = field(default_factory=dict)   # file id -> 'output' or 'error'


class ExportJobs:
    """In-memory job registry (lost on restart, like auth codes). A real server persists it."""
    def __init__(self):
        self.jobs: dict[str, ExportJob] = {}

    def owned(self, job_id: str, client_id: str) -> ExportJob | None:
        job = self.jobs.get(job_id)
        return job if job and job.client_id == client_id else None

    def owner_of_file(self, file_id: str, client_id: str) -> ExportJob | None:
        for job in self.jobs.values():
            if job.client_id == client_id and file_id in job.files:
                return job
        return None


def _outcome(status: int, message: str) -> JSONResponse:
    code = {400: "invalid", 401: "login", 403: "forbidden", 404: "not-found", 405: "not-supported"}.get(status, "exception")
    return JSONResponse(
        {"resourceType": "OperationOutcome",
         "issue": [{"severity": "error", "code": code, "diagnostics": message}]},
        status_code=status, media_type=FHIR_JSON)


async def handle(request: Request, path: str, claims: dict, log: dict):
    """Entry point for any /fhir request made with a system token."""
    s, audit = request.app.state.settings, request.app.state.audit
    client_id, scope = claims.get("client_id"), claims.get("scope", "")
    client = s.backend_clients.get(client_id)
    if not client:
        # Signed by us, but not a member token and not a registered backend client.
        audit.record(**log, status=401, reason="token has no patient and no backend client")
        return _outcome(401, "Invalid or expired token")

    log.update(client_id=client_id, scope=scope, grant="client_credentials")
    try:
        plan = plan_system_request(request.method, path, list(request.query_params.multi_items()),
                                   scope, client.get("groups") or [])
    except PolicyError as e:
        audit.record(**log, status=e.status, reason=e.message)
        return _outcome(e.status, e.message)

    try:
        if plan.kind == "kickoff":
            return await _kickoff(request, plan, client_id, log)
        if plan.kind == "status":
            return await _status(request, plan.job_id, client_id, log)
        return await _download(request, plan.file_id, client_id, log)
    except _Upstream as e:
        audit.record(**log, status=502, reason=str(e))
        return _outcome(502, "FHIR server is not reachable")


class _Upstream(Exception):
    """HAPI could not be reached or answered in a way we don't understand."""


async def _hapi_get(request: Request, url: str, **kwargs):
    try:
        return await request.app.state.http.get(url, **kwargs)
    except Exception:
        raise _Upstream("upstream unreachable")


# ---------------------------------------------------------------- 1. kick-off

async def _kickoff(request: Request, plan, client_id: str, log: dict):
    s, audit = request.app.state.settings, request.app.state.audit
    log.update(group=plan.group_id, types=",".join(plan.types))

    # Bulk Data kick-off is asynchronous; the client must say it expects that.
    if "respond-async" not in request.headers.get("prefer", "").lower():
        audit.record(**log, status=400, reason="missing Prefer: respond-async")
        return _outcome(400, "Bulk export requires the header 'Prefer: respond-async'")

    # Read the attribution list now. It is what every output line is checked against.
    r = await _hapi_get(request, f"{s.hapi_base_url}/Group/{plan.group_id}", headers={"Accept": FHIR_JSON})
    if r.status_code != 200:
        audit.record(**log, status=404, reason="attribution group not found upstream")
        return _outcome(404, "Resource not found")
    members = group_member_ids(r.json())

    r = await _hapi_get(request, f"{s.hapi_base_url}/Group/{plan.group_id}/$export", params=list(plan.params),
                        headers={"Accept": FHIR_JSON, "Prefer": "respond-async"})
    job_id = r.headers.get("content-location", "").partition("_jobId=")[2]
    if r.status_code != 202 or not job_id:
        raise _Upstream(f"unexpected kick-off response {r.status_code}")

    request.app.state.exports.jobs[job_id] = ExportJob(client_id, plan.group_id, members, plan.types)
    audit.record(**log, status=202, job=job_id, members=len(members))
    return Response(status_code=202, headers={
        "Content-Location": f"{s.fhir_base}/$export-poll-status?_jobId={job_id}"})


# ---------------------------------------------------------------- 2. status

async def _status(request: Request, job_id: str, client_id: str, log: dict):
    s, audit = request.app.state.settings, request.app.state.audit
    log.update(job=job_id)
    job = request.app.state.exports.owned(job_id, client_id)
    if not job:
        # Another client's job is reported as not found, never as forbidden.
        audit.record(**log, status=404, reason="no such export job for this client")
        return _outcome(404, "Resource not found")

    r = await _hapi_get(request, f"{s.hapi_base_url}/$export-poll-status", params={"_jobId": job_id},
                        headers={"Accept": "application/json"})
    if r.status_code == 202:
        audit.record(**log, status=202)
        return Response(status_code=202, headers={
            "X-Progress": r.headers.get("x-progress", "in progress"), "Retry-After": POLL_SECONDS})
    if r.status_code != 200:
        audit.record(**log, status=r.status_code, reason="upstream status")
        return _outcome(r.status_code if r.status_code < 500 else 502, "Export failed or is no longer available")

    # Finished. Rebuild the manifest so every link points at the gateway, and
    # remember which files belong to this job: only those can be downloaded.
    upstream = r.json()

    def files(key: str, kind: str) -> list:
        out = []
        for item in upstream.get(key) or []:
            file_id = item.get("url", "").rpartition("/Binary/")[2]
            if not file_id or (kind == "output" and item.get("type") not in job.types):
                continue
            job.files[file_id] = kind
            out.append({"type": item.get("type"), "url": f"{s.fhir_base}/Binary/{file_id}"})
        return out

    manifest = {
        "transactionTime": upstream.get("transactionTime"),
        "request": upstream.get("request", "").replace(s.hapi_base_url, s.fhir_base),
        "requiresAccessToken": True,
        "output": files("output", "output"),
        "error": files("error", "error"),
    }
    audit.record(**log, status=200, files=len(manifest["output"]))
    return JSONResponse(manifest)


# ---------------------------------------------------------------- 3. download

async def _download(request: Request, file_id: str, client_id: str, log: dict):
    s, audit, http = request.app.state.settings, request.app.state.audit, request.app.state.http
    job = request.app.state.exports.owner_of_file(file_id, client_id)
    if not job:
        audit.record(**log, status=404, reason="file is not part of this client's exports")
        return _outcome(404, "Resource not found")
    kind = job.files[file_id]
    log.update(job_group=job.group_id, file_kind=kind)

    try:
        upstream = await http.send(
            http.build_request("GET", f"{s.hapi_base_url}/Binary/{file_id}", headers={"Accept": NDJSON}),
            stream=True)
    except Exception:
        raise _Upstream("upstream unreachable")
    if upstream.status_code != 200:
        await upstream.aclose()
        audit.record(**log, status=upstream.status_code, reason="upstream status")
        return _outcome(404 if upstream.status_code == 404 else 502, "Export file is not available")

    def allowed(resource: dict) -> bool:
        if kind == "error":     # error files hold OperationOutcomes, never member data
            return resource.get("resourceType") == "OperationOutcome"
        return export_line_visible(resource, job.members, job.types)

    async def lines():
        """Stream the file through, one resource per line, dropping anything not allowed."""
        kept = dropped = 0
        try:
            async for line in upstream.aiter_lines():
                if not line.strip():
                    continue
                try:
                    resource = json.loads(line)
                    ok = allowed(resource)
                except ValueError:
                    ok = False      # a line we can't read is a line we don't send
                if ok:
                    kept += 1
                    # Providers don't get cost amounts (CMS excludes remittances and
                    # cost-sharing from Provider Access), so claims are rewritten.
                    if resource.get("resourceType") in FINANCIAL_TYPES:
                        line = json.dumps(redact_financials(resource), separators=(",", ":"))
                    yield line + "\n"
                else:
                    dropped += 1
        finally:
            await upstream.aclose()
            # `dropped` should always be 0. Anything else means HAPI returned data
            # outside the attributed group and this check caught it.
            audit.record(**log, status=200, entries=kept, dropped=dropped)

    return StreamingResponse(lines(), media_type=NDJSON)
