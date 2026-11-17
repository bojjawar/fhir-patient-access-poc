"""Prior authorization coverage rules and the decision logic (Phase 4).

This is the payer's BUSINESS logic, kept apart from the access rules in policy.py:
  * which services need prior authorization
  * what documentation each one needs (a FHIR Questionnaire)
  * how a request is decided: approved, denied (with a specific reason), or pended

Everything here is a pure function over plain data, so it is easy to read and test.
Real payers hold thousands of such rules in a utilization-management system and
many decisions go to a clinician; three hand-written rules are enough to show the flow.
"""
from dataclasses import dataclass

# A made-up code system. Real orders use CPT/HCPCS codes, which are licensed.
SERVICE_SYSTEM = "http://example.org/fhir/CodeSystem/demo-services"
REVIEW_SYSTEM = "http://example.org/fhir/CodeSystem/prior-auth-review"
APPROVED, DENIED, PENDED = "approved", "denied", "pended"
# The X12 278 review-action codes that Da Vinci PAS responses carry.
X12_ACTION = {APPROVED: "A1", DENIED: "A3", PENDED: "A4"}
APPROVAL_DAYS = 90
# CMS-0057-F decision deadlines: 72 hours for expedited requests, 7 calendar days for standard.
DECISION_HOURS = {"stat": 72, "normal": 7 * 24}

RULES = {
    "MRI-BRAIN": {
        "display": "MRI of the brain",
        "required": True,
        "questionnaire": "pa-mri-brain",
        "questions": [
            {"linkId": "symptom-weeks", "text": "For how many weeks has the patient had symptoms?", "type": "integer"},
            {"linkId": "conservative-therapy", "text": "Has conservative therapy been tried?", "type": "boolean"},
        ],
        # Every criterion must pass. `fail` is the specific reason given on a denial.
        "criteria": [
            {"linkId": "symptom-weeks", "op": "min", "value": 6, "fail": "symptoms have lasted less than 6 weeks"},
            {"linkId": "conservative-therapy", "op": "is", "value": True, "fail": "conservative therapy has not been tried"},
        ],
    },
    "KNEE-REPLACEMENT": {
        "display": "Total knee replacement",
        "required": True,
        "questionnaire": "pa-knee-replacement",
        "questions": [
            {"linkId": "imaging-confirms-arthritis", "text": "Does imaging confirm advanced arthritis?", "type": "boolean"},
            {"linkId": "physical-therapy-weeks", "text": "How many weeks of physical therapy were completed?", "type": "integer"},
        ],
        "criteria": [
            {"linkId": "imaging-confirms-arthritis", "op": "is", "value": True, "fail": "imaging does not confirm advanced arthritis"},
            {"linkId": "physical-therapy-weeks", "op": "min", "value": 12, "fail": "fewer than 12 weeks of physical therapy were completed"},
        ],
    },
    "PHYSICAL-THERAPY": {"display": "Physical therapy visit", "required": False},
}


@dataclass
class Decision:
    action: str          # APPROVED, DENIED or PENDED
    reason: str          # always filled in; for a denial it is the specific reason CMS requires


def find_rule(codeable_concept: dict):
    """(code, rule) for the first coding we have a rule for, else (code or '', None)."""
    codings = [c for c in (codeable_concept or {}).get("coding") or [] if isinstance(c, dict)]
    for c in codings:
        if c.get("system") == SERVICE_SYSTEM and c.get("code") in RULES:
            return c["code"], RULES[c["code"]]
    return (str(codings[0].get("code", "")) if codings else ""), None


def questionnaire(questionnaire_id: str) -> dict | None:
    """The documentation requirements for one rule, as a FHIR Questionnaire."""
    for code, rule in RULES.items():
        if rule.get("questionnaire") == questionnaire_id:
            return {
                "resourceType": "Questionnaire", "id": questionnaire_id, "status": "active",
                "title": f"Prior authorization documentation: {rule['display']}",
                "code": [{"system": SERVICE_SYSTEM, "code": code, "display": rule["display"]}],
                "item": [{**q, "required": True} for q in rule["questions"]],
            }
    return None


def answers(questionnaire_response: dict | None, questionnaire_id: str) -> dict:
    """{linkId: value} from a QuestionnaireResponse, if it answers the right Questionnaire."""
    qr = questionnaire_response or {}
    if not str(qr.get("questionnaire", "")).endswith(f"Questionnaire/{questionnaire_id}"):
        return {}
    out = {}
    for item in qr.get("item") or []:
        for answer in (item.get("answer") or [])[:1]:
            for key in ("valueBoolean", "valueInteger", "valueDecimal", "valueString"):
                if key in answer:
                    out[item.get("linkId")] = answer[key]
    return out


def decide(rule: dict | None, questionnaire_response: dict | None) -> Decision:
    """Decide one requested service."""
    if rule is None:
        # We can't automate what we have no rule for: a person has to look at it.
        return Decision(PENDED, "This service is not covered by automated rules and has been sent for manual review")
    if not rule["required"]:
        return Decision(APPROVED, "No prior authorization is required for this service")

    given = answers(questionnaire_response, rule["questionnaire"])
    missing = [q["linkId"] for q in rule["questions"] if q["linkId"] not in given]
    if missing:
        return Decision(PENDED, f"Additional documentation is required: complete Questionnaire/{rule['questionnaire']} "
                                f"(missing: {', '.join(missing)})")

    failed = []
    for c in rule["criteria"]:
        value = given[c["linkId"]]
        # bool is a kind of int in Python, so check the type exactly before comparing numbers.
        passed = (value is c["value"]) if c["op"] == "is" else (type(value) in (int, float) and value >= c["value"])
        if not passed:
            failed.append(c["fail"])
    if failed:
        return Decision(DENIED, "Medical necessity criteria not met: " + "; ".join(failed))
    return Decision(APPROVED, "Medical necessity criteria met")


def claim_response(suffix: str, claim: dict, decision: Decision, today: str, valid_until: str,
                   insurer: dict, decided_by: str = "automated rules") -> dict:
    """The payer's answer to a prior authorization request, as a FHIR ClaimResponse.

    Shaped like a Da Vinci PAS response (outcome, preAuthRef, a review action per
    item) but not validated against that profile.
    """
    response = {
        "resourceType": "ClaimResponse", "id": f"par-{suffix}", "status": "active",
        "type": claim.get("type"), "use": "preauthorization",
        "patient": claim["patient"], "created": claim.get("created"),
        "insurer": {"identifier": insurer}, "requestor": claim.get("provider"),
        "request": {"reference": f"Claim/{claim['id']}"},
        # "queued" tells the provider the decision is still to come; "complete" means decided.
        "outcome": "queued" if decision.action == PENDED else "complete",
        "disposition": f"{decision.action.capitalize()}: {decision.reason}",
        "item": [{"itemSequence": 1, "adjudication": [{
            "category": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/adjudication", "code": "submitted"}]},
            "reason": {"coding": [{"system": REVIEW_SYSTEM, "code": decision.action},
                                  {"system": "https://codesystem.x12.org/005010/306", "code": X12_ACTION[decision.action]}]},
        }]}],
        "processNote": [{"text": f"{decision.reason} (decided by {decided_by})"}],
    }
    if decision.action == APPROVED:
        response["preAuthRef"] = f"PA-{suffix.upper()}"
        response["preAuthPeriod"] = {"start": today, "end": valid_until}
    return response


def review_action(claim_response_resource: dict) -> str:
    """approved / denied / pended, read back from a stored ClaimResponse."""
    for item in claim_response_resource.get("item") or []:
        for adj in item.get("adjudication") or []:
            for c in (adj.get("reason") or {}).get("coding") or []:
                if c.get("system") == REVIEW_SYSTEM:
                    return c.get("code", "")
    return ""
