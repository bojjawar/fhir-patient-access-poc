"""Authorization policy for the Patient Access API.

Pure functions, no I/O, so the rules are easy to read and unit test:
  * which SMART scopes we accept and what they allow
  * how a member's request is rewritten so it can only touch their own data
  * the response check that drops anything outside the member's compartment
"""
import re
from dataclasses import dataclass

# Resource types in the Patient compartment that this POC exposes, and the
# element that points back at the patient.
COMPARTMENT_FIELDS = {
    "AllergyIntolerance": "patient",
    "CarePlan": "subject",
    "CareTeam": "subject",
    "Claim": "patient",
    "Condition": "subject",
    "Coverage": "beneficiary",
    "Device": "patient",
    "DiagnosticReport": "subject",
    "DocumentReference": "subject",
    "Encounter": "subject",
    "ExplanationOfBenefit": "patient",
    "Goal": "subject",
    "ImagingStudy": "subject",
    "Immunization": "patient",
    "MedicationAdministration": "subject",
    "MedicationRequest": "subject",
    "Observation": "subject",
    "Procedure": "subject",
}

# Non-member reference data a member app may read (who treated me, where).
REFERENCE_TYPES = {"Organization", "Practitioner", "PractitionerRole", "Location", "Medication"}

# Search parameters a client may not set itself: the gateway sets the patient.
PATIENT_PARAM_BASES = {"patient", "subject", "beneficiary", "_id"}
# Parameters that could pull in other members' data; not supported here.
BLOCKED_PARAMS = {"_has", "_revinclude"}

BASE_SCOPES = {"openid", "fhirUser", "launch/patient", "offline_access", "online_access"}
_SCOPE_RE = re.compile(r"^patient/(\*|[A-Z][A-Za-z]+)\.(read|\*|[cruds]+)$")
_TYPE_RE = re.compile(r"^[A-Z][A-Za-z]+$")
_PATIENT_REF_RE = re.compile(r"(?:^|/)Patient/([^/]+)")


class PolicyError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class UpstreamRequest:
    path: str                     # appended to the HAPI base ('' = base)
    params: list                  # list of (name, value)
    check: str                    # 'single' or 'bundle'


# ---------------------------------------------------------------- scopes

def is_supported_scope(scope: str) -> bool:
    return scope in BASE_SCOPES or bool(_SCOPE_RE.match(scope))


def _patient_scopes(scope_str: str):
    """Yield (resource_type, permissions) for each patient/ scope.

    SMART v1 `.read` and `.*` grant read+search; SMART v2 letters are used as-is.
    """
    for s in scope_str.split():
        m = _SCOPE_RE.match(s)
        if not m:
            continue
        rtype, perm = m.groups()
        perms = {"r", "s"} if perm in ("read", "*") else set(perm)
        yield rtype, perms


def scope_allows(scope_str: str, resource_type: str, action: str) -> bool:
    """action: 'r' (read) or 's' (search)."""
    return any(
        (rtype == "*" or rtype == resource_type) and action in perms
        for rtype, perms in _patient_scopes(scope_str)
    )


def has_wildcard_read(scope_str: str) -> bool:
    return any(rtype == "*" and "r" in perms for rtype, perms in _patient_scopes(scope_str))


# ---------------------------------------------------------------- requests

def _param_base(name: str) -> str:
    return name.split(":")[0].split(".")[0]


def plan_request(method: str, path: str, params: list, patient_id: str, scope: str) -> UpstreamRequest:
    """Turn a member's FHIR request into the request we send to HAPI, or refuse it."""
    if method != "GET":
        raise PolicyError(405, "The Patient Access API is read-only")

    params = [(k, v) for k, v in params if k != "_format"]
    for k, _ in params:
        if _param_base(k) in BLOCKED_PARAMS:
            raise PolicyError(400, f"Search parameter '{k}' is not supported")

    parts = [p for p in path.split("/") if p]

    # Paging links returned by an earlier search: GET [base]?_getpages=...
    if not parts:
        if any(k == "_getpages" for k, _ in params):
            return UpstreamRequest("", params, "bundle")
        raise PolicyError(400, "System-level search is not supported")

    rtype = parts[0]
    if not _TYPE_RE.match(rtype):
        raise PolicyError(404, "Unknown resource type")
    if rtype != "Patient" and rtype not in COMPARTMENT_FIELDS and rtype not in REFERENCE_TYPES:
        raise PolicyError(403, f"{rtype} is not exposed by this API")

    # Search: [type]?params
    if len(parts) == 1:
        if not scope_allows(scope, rtype, "s"):
            raise PolicyError(403, f"Token scope does not allow searching {rtype}")
        if rtype == "Patient":
            kept = [(k, v) for k, v in params if _param_base(k) != "_id"]
            return UpstreamRequest(rtype, kept + [("_id", patient_id)], "bundle")
        if rtype in COMPARTMENT_FIELDS:
            kept = [(k, v) for k, v in params if _param_base(k) not in PATIENT_PARAM_BASES]
            return UpstreamRequest(rtype, kept + [("patient", f"Patient/{patient_id}")], "bundle")
        return UpstreamRequest(rtype, params, "bundle")

    # Patient/[id]/$everything
    if len(parts) == 3 and rtype == "Patient" and parts[2] == "$everything":
        if parts[1] != patient_id:
            raise PolicyError(404, "Resource not found")
        if not has_wildcard_read(scope):
            raise PolicyError(403, "$everything requires patient/*.read")
        return UpstreamRequest("/".join(parts), params, "bundle")

    # Read: [type]/[id]  or vread: [type]/[id]/_history/[vid]
    if len(parts) == 2 or (len(parts) == 4 and parts[2] == "_history"):
        if not scope_allows(scope, rtype, "r"):
            raise PolicyError(403, f"Token scope does not allow reading {rtype}")
        if rtype == "Patient" and parts[1] != patient_id:
            raise PolicyError(404, "Resource not found")
        return UpstreamRequest("/".join(parts), params, "single")

    raise PolicyError(404, "Unsupported interaction")


# ---------------------------------------------------------------- responses

def owning_patient(resource: dict) -> str | None:
    """The member a resource belongs to, or None if it isn't member data we expose."""
    rtype = resource.get("resourceType")
    if rtype == "Patient":
        return resource.get("id") or None
    if rtype in COMPARTMENT_FIELDS:
        ref = (resource.get(COMPARTMENT_FIELDS[rtype]) or {}).get("reference", "")
        m = _PATIENT_REF_RE.search(ref)
        return m.group(1) if m else None
    return None


def resource_visible(resource: dict, patient_id: str) -> bool:
    """True if a resource returned by HAPI may be shown to this member."""
    rtype = resource.get("resourceType")
    if rtype == "Patient" or rtype in COMPARTMENT_FIELDS:
        return owning_patient(resource) == patient_id
    return rtype in REFERENCE_TYPES or rtype == "OperationOutcome"


def filter_bundle(bundle: dict, patient_id: str):
    """Drop any entry outside the member's compartment. Returns (bundle, dropped)."""
    entries = bundle.get("entry") or []
    kept = [e for e in entries if resource_visible(e.get("resource") or {}, patient_id)]
    dropped = len(entries) - len(kept)
    if entries:
        bundle["entry"] = kept
    return bundle, dropped


def rewrite_urls(body: dict, upstream_base: str, public_base: str) -> dict:
    """Point Bundle links and fullUrls at the gateway instead of HAPI."""
    if body.get("resourceType") != "Bundle":
        return body
    for link in body.get("link") or []:
        if "url" in link:
            link["url"] = link["url"].replace(upstream_base, public_base)
    for entry in body.get("entry") or []:
        if "fullUrl" in entry:
            entry["fullUrl"] = entry["fullUrl"].replace(upstream_base, public_base)
    return body


# ================================================================ Provider Access API
#
# Phase 2. A provider organisation's backend system gets a *system* token
# (SMART Backend Services, no member signs in) and may do exactly one thing:
# bulk-export the members attributed to it, via Group/{id}/$export.
#
# The same two ideas as the member rules apply, with "the member" replaced by
# "the attributed group":
#   * the request is rewritten/pinned (only the client's own Group, only
#     resource types its scopes allow)
#   * every line of every output file is checked again before it leaves.

# What a bulk export may contain: member data only, no reference data.
EXPORT_TYPES = {"Patient"} | set(COMPARTMENT_FIELDS)
# The only kick-off parameters we accept; anything else is refused.
EXPORT_PARAMS = {"_type", "_since", "_outputFormat"}
NDJSON_FORMATS = {"application/fhir+ndjson", "application/ndjson", "ndjson"}

_SYSTEM_SCOPE_RE = re.compile(r"^system/(\*|[A-Z][A-Za-z]+)\.(read|\*|[cruds]+)$")
_ID_RE = re.compile(r"^[A-Za-z0-9\-.]{1,64}$")


@dataclass
class SystemRequest:
    kind: str                     # 'kickoff', 'status' or 'download'
    group_id: str = ""            # kickoff
    types: tuple = ()             # kickoff: resource types to export (sorted)
    params: tuple = ()            # kickoff: (name, value) pairs sent to HAPI
    job_id: str = ""              # status
    file_id: str = ""             # download


def _system_scope(scope: str):
    """(resource_type, permissions) for one system/ scope, or None."""
    m = _SYSTEM_SCOPE_RE.match(scope)
    if not m:
        return None
    rtype, perm = m.groups()
    return rtype, ({"r", "s"} if perm in ("read", "*") else set(perm))


def is_supported_system_scope(scope: str) -> bool:
    return _system_scope(scope) is not None


def system_scope_covered(scope: str, registered: list) -> bool:
    """True if a requested system scope is within what the client was registered for.

    A client registered for `system/*.read` may ask for the narrower
    `system/Patient.read`, but never the other way round.
    """
    want = _system_scope(scope)
    if not want:
        return False
    for allowed in (_system_scope(s) for s in registered):
        if allowed and allowed[0] in ("*", want[0]) and want[1] <= allowed[1]:
            return True
    return False


def system_export_types(scope_str: str) -> set:
    """Resource types a system token may export (needs read permission)."""
    types = set()
    for rtype, perms in filter(None, (_system_scope(s) for s in scope_str.split())):
        if "r" in perms:
            types |= EXPORT_TYPES if rtype == "*" else ({rtype} & EXPORT_TYPES)
    return types


def plan_system_request(method: str, path: str, params: list, scope: str, client_groups: list) -> SystemRequest:
    """Decide what a system (provider) token may do, or refuse it."""
    if method != "GET":
        raise PolicyError(405, "The Provider Access API is read-only")
    parts = [p for p in path.split("/") if p]

    # Kick-off: Group/[id]/$export
    if len(parts) == 3 and parts[0] == "Group" and parts[2] == "$export":
        group_id = parts[1]
        # Someone else's Group looks exactly like a Group that doesn't exist.
        if group_id not in client_groups:
            raise PolicyError(404, "Resource not found")
        allowed = system_export_types(scope)
        if not allowed:
            raise PolicyError(403, "Token scope does not allow bulk export")

        requested, since = set(), None
        for name, value in params:
            if name not in EXPORT_PARAMS:
                raise PolicyError(400, f"Export parameter '{name}' is not supported")
            if name == "_outputFormat" and value not in NDJSON_FORMATS:
                raise PolicyError(400, "Only NDJSON output is supported")
            if name == "_since":
                since = value
            if name == "_type":
                requested |= {t for t in value.split(",") if t}
        for rtype in sorted(requested):
            if rtype not in EXPORT_TYPES:
                raise PolicyError(403, f"{rtype} is not exposed by this API")
            if rtype not in allowed:
                raise PolicyError(403, f"Token scope does not allow exporting {rtype}")

        # Always send an explicit _type list, so HAPI never decides the types for us.
        types = tuple(sorted(requested or allowed))
        upstream = [("_type", ",".join(types)), ("_outputFormat", "application/fhir+ndjson")]
        if since:
            upstream.append(("_since", since))
        return SystemRequest("kickoff", group_id=group_id, types=types, params=tuple(upstream))

    # Status: $export-poll-status?_jobId=...
    if parts == ["$export-poll-status"]:
        job_ids = [v for k, v in params if k == "_jobId"]
        if len(job_ids) != 1 or not _ID_RE.match(job_ids[0]):
            raise PolicyError(400, "Exactly one _jobId is required")
        return SystemRequest("status", job_id=job_ids[0])

    # Download one output file: Binary/[id]
    if len(parts) == 2 and parts[0] == "Binary" and _ID_RE.match(parts[1]):
        return SystemRequest("download", file_id=parts[1])

    raise PolicyError(403, "System tokens can only use Group/[id]/$export")


def group_member_ids(group: dict) -> set:
    """Patient ids of the active members of an attribution Group."""
    ids = set()
    for member in group.get("member") or []:
        if member.get("inactive"):
            continue
        m = _PATIENT_REF_RE.search((member.get("entity") or {}).get("reference", ""))
        if m:
            ids.add(m.group(1))
    return ids


def export_line_visible(resource: dict, member_ids: set, types) -> bool:
    """True if one resource in an export file may be sent to the provider.

    It must be a type this export asked for AND belong to an attributed member.
    """
    return resource.get("resourceType") in types and owning_patient(resource) in member_ids
