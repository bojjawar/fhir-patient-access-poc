"""The payer's clinical reviewer: list prior authorizations and decide pended ones (Phase 4).

Requests the automated rules can't settle are "pended" for a person to decide.
CMS-0057-F gives the payer 72 hours (expedited) or 7 calendar days (standard),
and a denial must state a specific reason. In production this is a
utilization-management workbench, not a script.

Usage (inside the gateway container):
    python review_prior_auth.py list
    python review_prior_auth.py approve pa-1a2b3c4d5e6f
    python review_prior_auth.py deny pa-1a2b3c4d5e6f "Imaging already performed within 30 days"
"""
import datetime
import os
import sys

import httpx

from app import pa_rules
from app.config import Settings

HAPI = os.getenv("HAPI_BASE_URL", "http://localhost:8080/fhir").rstrip("/")
JSON = {"Accept": "application/fhir+json", "Content-Type": "application/fhir+json"}


def list_all(client: httpx.Client):
    r = client.get(f"{HAPI}/ClaimResponse", headers=JSON,
                   params={"use": "preauthorization", "_count": "100", "_sort": "-created"})
    r.raise_for_status()
    entries = r.json().get("entry") or []
    if not entries:
        print("No prior authorizations on file.")
    for e in entries:
        c = e["resource"]
        print(f"{c['request']['reference'].split('/')[1]:18} {pa_rules.review_action(c):9} "
              f"{c['patient']['reference']:15} {c.get('disposition', '')[:90]}")


def decide(client: httpx.Client, claim_id: str, action: str, reason: str):
    claim = client.get(f"{HAPI}/Claim/{claim_id}", headers=JSON)
    current = client.get(f"{HAPI}/ClaimResponse/par-{claim_id[3:]}", headers=JSON)
    if claim.status_code != 200 or current.status_code != 200:
        sys.exit(f"No prior authorization with id {claim_id}.")
    if pa_rules.review_action(current.json()) != pa_rules.PENDED:
        sys.exit(f"{claim_id} has already been decided; only pended requests can be reviewed.")

    today = datetime.date.today()
    response = pa_rules.claim_response(
        claim_id[3:], claim.json(), pa_rules.Decision(action, reason), today.isoformat(),
        (today + datetime.timedelta(days=pa_rules.APPROVAL_DAYS)).isoformat(),
        Settings().organization, decided_by="clinical reviewer")
    client.put(f"{HAPI}/ClaimResponse/{response['id']}", json=response, headers=JSON).raise_for_status()
    print(f"{claim_id} is now {action}. The provider sees this on its next $inquire, and the member "
          f"through the Patient Access API.")


if __name__ == "__main__":
    args = sys.argv[1:]
    with httpx.Client(timeout=60) as http:
        if args[:1] == ["list"]:
            list_all(http)
        elif args[:1] == ["approve"] and len(args) == 2:
            decide(http, args[1], pa_rules.APPROVED, "Medical necessity confirmed on clinical review")
        elif args[:1] == ["deny"] and len(args) == 3 and args[2].strip():
            # A denial without a specific reason is not allowed.
            decide(http, args[1], pa_rules.DENIED, args[2].strip())
        else:
            sys.exit(__doc__)
