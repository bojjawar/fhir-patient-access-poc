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
    # Phase 4: the payer's answer to a prior authorization request. Members see
    # the status and any denial reason through the Patient Access API.
    "ClaimResponse": "patient",
    "Condition": "subject",
    # Phase 3: a member can see their own data-sharing consents (who they opted in for).
    "Consent": "patient",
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

# What a bulk export may contain: member data only, no reference data, and not
# the member's consent records (those are between the member and other payers).
EXPORT_TYPES = ({"Patient"} | set(COMPARTMENT_FIELDS)) - {"Consent"}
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


# ---------------------------------------------------------------- cost data
#
# CMS-0057-F excludes "provider remittances and enrollee cost-sharing" from both
# the Provider Access and the Payer-to-Payer APIs. The member still sees these
# amounts through the Patient Access API; other organisations do not.

FINANCIAL_TYPES = {"ExplanationOfBenefit", "Claim"}
_FINANCIAL_TOP = {"total", "payment", "benefitBalance", "adjudication"}
_FINANCIAL_ITEM = {"adjudication", "net", "unitPrice", "factor"}


def redact_financials(resource: dict) -> dict:
    """Return a copy of a claim/EOB without amounts. Other resources come back unchanged."""
    if resource.get("resourceType") == "ClaimResponse":
        # A prior authorization decision. Its item adjudication holds the review
        # action (approved/denied/pended), so keep that and drop only money.
        out = {k: v for k, v in resource.items() if k not in ("total", "payment")}
        for key in ("item", "addItem"):
            if isinstance(out.get(key), list):
                out[key] = [{**i, "adjudication": [{k: v for k, v in a.items() if k not in ("amount", "value")}
                                                   for a in i.get("adjudication") or [] if isinstance(a, dict)]}
                            for i in out[key] if isinstance(i, dict)]
        return out
    if resource.get("resourceType") not in FINANCIAL_TYPES:
        return resource

    def strip_item(item: dict) -> dict:
        out = {k: v for k, v in item.items() if k not in _FINANCIAL_ITEM}
        for nested in ("detail", "subDetail"):          # line items can nest two levels deep
            if isinstance(out.get(nested), list):
                out[nested] = [strip_item(d) for d in out[nested] if isinstance(d, dict)]
        return out

    out = {k: v for k, v in resource.items() if k not in _FINANCIAL_TOP}
    for key in ("item", "addItem"):
        if isinstance(out.get(key), list):
            out[key] = [strip_item(i) for i in out[key] if isinstance(i, dict)]
    return out


# ================================================================ Payer-to-Payer API
#
# Phase 3. A member who joins a new health plan can opt in to having their
# history sent over from this (the previous) plan. The new payer's backend:
#
#   1. POST /fhir/Patient/$member-match   "do you know this member? here is their consent"
#   2. GET  /fhir/Patient/{id}/$everything   the member's data, minus cost amounts
#
# The member's opt-in is a FHIR Consent resource. It is the ONLY thing that
# authorises step 2: no active consent naming this payer, no data.

PAYER_PAGE_PARAMS = {"_getpages", "_getpagesoffset", "_count", "_bundletype", "_pretty"}
CONSENT_POLICIES = ("#regular", "#sensitive")       # the two HRex consent policies
RECIPIENT_ROLE, SOURCE_ROLE = "IRCP", "performer"   # actor roles inside the Consent


@dataclass
class PayerRequest:
    kind: str                     # 'member_match', 'everything' or 'page'
    patient_id: str = ""          # everything
    page_id: str = ""             # page
    params: tuple = ()            # (name, value) pairs sent to HAPI


def system_scope_allows(scope_str: str, resource_type: str, action: str) -> bool:
    return any(rtype in ("*", resource_type) and action in perms
               for rtype, perms in filter(None, (_system_scope(s) for s in scope_str.split())))


def has_system_wildcard_read(scope_str: str) -> bool:
    return any(rtype == "*" and "r" in perms
               for rtype, perms in filter(None, (_system_scope(s) for s in scope_str.split())))


def plan_payer_request(method: str, path: str, params: list, scope: str) -> PayerRequest:
    """Decide what another payer's system token may do, or refuse it."""
    parts = [p for p in path.split("/") if p]

    # The single non-GET interaction in the whole API. $member-match is defined
    # as POST because it carries the member's demographics and consent in the body.
    if parts == ["Patient", "$member-match"]:
        if method != "POST":
            raise PolicyError(405, "$member-match must be a POST")
        if not system_scope_allows(scope, "Patient", "r"):
            raise PolicyError(403, "Token scope does not allow member matching")
        if params:
            raise PolicyError(400, "$member-match takes no URL parameters")
        return PayerRequest("member_match")

    if method != "GET":
        raise PolicyError(405, "The Payer-to-Payer API is read-only apart from $member-match")

    # The matched member's record: Patient/[id]/$everything
    if len(parts) == 3 and parts[0] == "Patient" and parts[2] == "$everything":
        if not _ID_RE.match(parts[1]):
            raise PolicyError(404, "Resource not found")
        if not has_system_wildcard_read(scope):
            raise PolicyError(403, "$everything requires system/*.read")
        if any(k != "_count" for k, _ in params):
            raise PolicyError(400, "Only _count is supported on $everything")
        return PayerRequest("everything", patient_id=parts[1], params=tuple(params))

    # Next page of an earlier $everything: GET [base]?_getpages=...
    if not parts:
        page_ids = [v for k, v in params if k == "_getpages"]
        if len(page_ids) != 1 or not _ID_RE.match(page_ids[0]) or any(k not in PAYER_PAGE_PARAMS for k, _ in params):
            raise PolicyError(400, "Unsupported paging request")
        return PayerRequest("page", page_id=page_ids[0], params=tuple(params))

    raise PolicyError(403, "Payer tokens can only use $member-match and Patient/[id]/$everything")


def _codes(concepts) -> set:
    """All coding.code values in a CodeableConcept or a list of them."""
    if isinstance(concepts, dict):
        concepts = [concepts]
    return {c.get("code") for cc in concepts or [] if isinstance(cc, dict)
            for c in cc.get("coding") or [] if isinstance(c, dict)}


def _actor_identifier(consent: dict, role: str):
    """(system, value) of the organisation playing `role` in the consent, or None."""
    for actor in (consent.get("provision") or {}).get("actor") or []:
        if isinstance(actor, dict) and role in _codes(actor.get("role")):
            ident = (actor.get("reference") or {}).get("identifier") or {}
            return ident.get("system"), ident.get("value")
    return None


def consent_refusal(consent: dict, recipient: dict, source: dict, today: str) -> str | None:
    """Why this Consent does NOT authorise sending data to `recipient`. None means it does.

    `recipient` and `source` are {"system", "value"} organisation identifiers:
    the payer asking for the data, and us. `today` is an ISO date (YYYY-MM-DD).
    Modelled on the Da Vinci HRex consent profile; every check must pass.
    """
    if not isinstance(consent, dict) or consent.get("resourceType") != "Consent":
        return "not a Consent resource"
    if consent.get("status") != "active":
        return "consent is not active"
    if "patient-privacy" not in _codes(consent.get("scope")):
        return "consent scope must be patient-privacy"
    if "IDSCL" not in _codes(consent.get("category")):
        return "consent category must be IDSCL (information disclosure)"
    if not any(str(p.get("uri", "")).endswith(CONSENT_POLICIES)
               for p in consent.get("policy") or [] if isinstance(p, dict)):
        return "consent policy must be the HRex regular or sensitive policy"

    provision = consent.get("provision") or {}
    if provision.get("type", "permit") != "permit":
        return "consent does not permit disclosure"
    period = provision.get("period") or {}
    start, end = str(period.get("start", ""))[:10], str(period.get("end", ""))[:10]
    if not start or not end:
        return "consent needs a start and an end date"
    if not (start <= today <= end):                 # ISO dates compare correctly as text
        return "consent is not in effect today"

    # The consent must name the two parties: us as the source, the caller as the
    # recipient. This is what stops payer B from using a consent given to payer A.
    if _actor_identifier(consent, SOURCE_ROLE) != (source.get("system"), source.get("value")):
        return "consent does not name this payer as the data source"
    if _actor_identifier(consent, RECIPIENT_ROLE) != (recipient.get("system"), recipient.get("value")):
        return "consent does not name the requesting payer as recipient"
    return None


def match_member(candidates: list, member_patient: dict, coverage: dict) -> dict | None:
    """The one Patient that the new payer's details identify, or None.

    All of these must agree: family name, first given name, birth date, gender
    (when sent) and the member ID from the member's old coverage. Zero matches
    and several matches are both "no match": we never guess.
    """
    name = (member_patient.get("name") or [{}])[0]
    family = str(name.get("family", "")).strip().lower()
    given = str((name.get("given") or [""])[0]).strip().lower()
    birth, gender = member_patient.get("birthDate"), member_patient.get("gender")
    member_id = str(coverage.get("subscriberId") or "").strip()
    if not (family and given and birth and member_id):
        return None

    def same_person(p: dict) -> bool:
        names = {(str(n.get("family", "")).lower(), str((n.get("given") or [""])[0]).lower())
                 for n in p.get("name") or []}
        ids = {i.get("value") for i in p.get("identifier") or []}
        return ((family, given) in names and p.get("birthDate") == birth and member_id in ids
                and (not gender or not p.get("gender") or p.get("gender") == gender))

    matches = [p for p in candidates if p.get("resourceType") == "Patient" and same_person(p)]
    return matches[0] if len(matches) == 1 else None


def stored_consent(consent: dict, patient_id: str, consent_id: str) -> dict:
    """The Consent we keep on file: only the fields we checked, re-pointed at our Patient.

    We never store the caller's document as-is; anything we did not validate is left out.
    """
    provision = consent.get("provision") or {}
    return {
        "resourceType": "Consent", "id": consent_id, "status": "active",
        "scope": consent.get("scope"), "category": consent.get("category"),
        "patient": {"reference": f"Patient/{patient_id}"},
        "dateTime": consent.get("dateTime"),
        "performer": [{"reference": f"Patient/{patient_id}"}],
        "policy": [{"uri": p["uri"]} for p in consent.get("policy") or []
                   if isinstance(p, dict) and str(p.get("uri", "")).endswith(CONSENT_POLICIES)],
        "provision": {
            "type": "permit", "period": provision.get("period"),
            "actor": [a for a in provision.get("actor") or []
                      if isinstance(a, dict) and _codes(a.get("role")) & {RECIPIENT_ROLE, SOURCE_ROLE}],
            "action": [{"coding": [{"system": "http://terminology.hl7.org/CodeSystem/consentaction",
                                    "code": "disclose"}]}],
        },
    }


def filter_payer_bundle(bundle: dict, patient_id: str):
    """What another payer may receive from a member's $everything.

    Same compartment check as for the member, then: consent records are held
    back and cost amounts are removed. Returns (bundle, dropped), where `dropped`
    counts resources outside the member's compartment (it should always be 0).
    """
    bundle, dropped = filter_bundle(bundle, patient_id)
    kept = []
    for entry in bundle.get("entry") or []:
        resource = entry.get("resource") or {}
        if resource.get("resourceType") == "Consent":
            continue
        kept.append({**entry, "resource": redact_financials(resource)})
    if "entry" in bundle:
        bundle["entry"] = kept
    return bundle, dropped


# ================================================================ Prior Authorization API
#
# Phase 4. A provider's backend asks the payer, before treating a member:
#
#   1. POST /cds-services/prior-auth-check   "does this order need prior authorization?"
#   2. GET  /fhir/Questionnaire/{id}         "what documentation do you need?"
#   3. POST /fhir/Claim/$submit              "here is the request" -> approved / denied / pended
#   4. POST /fhir/Claim/$inquire             "what happened to my pended request?"
#
# Who may ask is decided here. How a request is decided is in pa_rules.py.
# The access rule is the Phase 2 one again: a provider acts only for members
# attributed to it, and sees only the requests it submitted itself.

PA_OPERATIONS = {"$submit": "submit", "$inquire": "inquire"}
MAX_PA_ITEMS = 1          # POC: one requested service per prior authorization


def is_prior_auth_path(path: str) -> bool:
    """True for the /fhir paths that belong to the Prior Authorization API."""
    parts = [p for p in path.split("/") if p]
    return len(parts) == 2 and ((parts[0] == "Claim" and parts[1] in PA_OPERATIONS) or parts[0] == "Questionnaire")


def plan_prior_auth_request(method: str, path: str, params: list, scope: str) -> str:
    """'submit', 'inquire' or 'questionnaire' for a provider's system token, or refuse."""
    parts = [p for p in path.split("/") if p]
    if not is_prior_auth_path(path):
        raise PolicyError(403, "Not a prior authorization request")
    if params:
        raise PolicyError(400, "Prior authorization requests take no URL parameters")

    if parts[0] == "Questionnaire":
        if method != "GET":
            raise PolicyError(405, "Questionnaires are read-only")
        if not system_scope_allows(scope, "Questionnaire", "r"):
            raise PolicyError(403, "Token scope does not allow reading Questionnaire")
        if not _ID_RE.match(parts[1]):
            raise PolicyError(404, "Resource not found")
        return "questionnaire"

    # $submit and $inquire are operations and are POST by definition.
    if method != "POST":
        raise PolicyError(405, f"Claim/{parts[1]} must be a POST")
    if parts[1] == "$submit":
        # Submitting creates a record, so reading scopes are not enough: the client
        # must have been granted create on Claim explicitly.
        if not system_scope_allows(scope, "Claim", "c"):
            raise PolicyError(403, "Submitting a prior authorization requires the scope system/Claim.c")
        return "submit"
    if not system_scope_allows(scope, "ClaimResponse", "r"):
        raise PolicyError(403, "Token scope does not allow reading ClaimResponse")
    return "inquire"


def _bundle_resources(bundle: dict, resource_type: str) -> list:
    if not isinstance(bundle, dict) or bundle.get("resourceType") != "Bundle":
        raise PolicyError(400, "Send a FHIR Bundle")
    return [e["resource"] for e in bundle.get("entry") or []
            if isinstance(e, dict) and isinstance(e.get("resource"), dict)
            and e["resource"].get("resourceType") == resource_type]


def parse_preauth_bundle(bundle: dict):
    """(claim, questionnaire_response or None, patient_id) from a $submit Bundle, or refuse."""
    claims = _bundle_resources(bundle, "Claim")
    if len(claims) != 1:
        raise PolicyError(400, "The Bundle must contain exactly one Claim")
    claim = claims[0]
    if claim.get("use") != "preauthorization":
        raise PolicyError(400, "Claim.use must be 'preauthorization'")
    patient_id = owning_patient(claim)
    if not patient_id or not _ID_RE.match(patient_id):
        raise PolicyError(400, "Claim.patient must reference a Patient")
    items = [i for i in claim.get("item") or [] if isinstance(i, dict)]
    if len(items) != MAX_PA_ITEMS or not isinstance(items[0].get("productOrService"), dict):
        raise PolicyError(400, "The Claim must have exactly one item with a productOrService code")
    responses = _bundle_resources(bundle, "QuestionnaireResponse")
    if len(responses) > 1:
        raise PolicyError(400, "Send at most one QuestionnaireResponse")
    return claim, (responses[0] if responses else None), patient_id


def parse_inquiry_bundle(bundle: dict) -> str:
    """The id of the prior authorization a $inquire Bundle asks about, or refuse."""
    claims = _bundle_resources(bundle, "Claim")
    ids = [str(i.get("value", "")) for c in claims for i in c.get("identifier") or [] if isinstance(i, dict)]
    if len(claims) != 1 or len(ids) != 1 or not _ID_RE.match(ids[0]):
        raise PolicyError(400, "Send one Claim with one identifier: the id of the prior authorization")
    return ids[0]


def stored_preauth_claim(claim: dict, claim_id: str, patient_id: str, provider: dict, insurer: dict,
                         created: str) -> dict:
    """The prior authorization request we keep on file.

    Rebuilt from the fields we checked. Two things are never taken from the
    caller: `provider` is the organisation the token belongs to, and `insurer` is us.
    """
    item = (claim.get("item") or [{}])[0]
    return {
        "resourceType": "Claim", "id": claim_id, "status": "active", "use": "preauthorization",
        "type": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/claim-type", "code": "professional"}]},
        "patient": {"reference": f"Patient/{patient_id}"},
        "created": created,
        "provider": {"identifier": provider},
        "insurer": {"identifier": insurer},
        # "stat" = expedited (decision due in 72 hours); anything else is a standard request.
        "priority": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/processpriority",
                                 "code": "stat" if "stat" in _codes(claim.get("priority")) else "normal"}]},
        "item": [{"sequence": 1, "productOrService": {
            "coding": [{k: c[k] for k in ("system", "code", "display") if isinstance(c.get(k), str)}
                       for c in item["productOrService"].get("coding") or [] if isinstance(c, dict)]}}],
    }


def owns_prior_auth(claim: dict, provider: dict) -> bool:
    """True if this stored Claim is a prior authorization submitted by this provider."""
    ident = (claim.get("provider") or {}).get("identifier") or {}
    return (claim.get("resourceType") == "Claim" and claim.get("use") == "preauthorization"
            and bool(provider.get("value")) and (ident.get("system"), ident.get("value")) == (provider.get("system"), provider.get("value")))
