"""List or withdraw the Payer-to-Payer consents on file (Phase 3).

A member can change their mind. Withdrawing a consent sets its status to
"inactive"; the gateway re-reads consents on every request, so the other payer
loses access immediately. In production this is driven by the member portal or
call centre, not a script.

Usage (inside the gateway container):
    python p2p_consents.py list
    python p2p_consents.py withdraw p2p-payer-demo-1433
"""
import os
import sys

import httpx

HAPI = os.getenv("HAPI_BASE_URL", "http://localhost:8080/fhir").rstrip("/")
JSON = {"Accept": "application/fhir+json", "Content-Type": "application/fhir+json"}


def list_consents(client: httpx.Client):
    r = client.get(f"{HAPI}/Consent", params={"_count": "100"}, headers=JSON)
    r.raise_for_status()
    entries = r.json().get("entry") or []
    if not entries:
        print("No consents on file.")
    for e in entries:
        c = e["resource"]
        period = (c.get("provision") or {}).get("period") or {}
        print(f"{c['id']:36} {c.get('status'):9} {c['patient']['reference']:16} "
              f"{period.get('start', '?')} to {period.get('end', '?')}")


def withdraw(client: httpx.Client, consent_id: str):
    r = client.get(f"{HAPI}/Consent/{consent_id}", headers=JSON)
    if r.status_code != 200:
        sys.exit(f"No consent with id {consent_id}.")
    consent = {**r.json(), "status": "inactive"}
    client.put(f"{HAPI}/Consent/{consent_id}", json=consent, headers=JSON).raise_for_status()
    print(f"Consent/{consent_id} is now inactive. The other payer can no longer read this member's data.")


if __name__ == "__main__":
    args = sys.argv[1:]
    with httpx.Client(timeout=60) as http:
        if args[:1] == ["list"]:
            list_consents(http)
        elif args[:1] == ["withdraw"] and len(args) == 2:
            withdraw(http, args[1])
        else:
            sys.exit(__doc__)
