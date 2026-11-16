"""Create the demo provider's attribution Group in HAPI (Provider Access API, Phase 2).

An attribution list answers "which of our members is this provider treating?".
The payer maintains it; the provider may bulk-export only the members on it.

In production the list comes from claims and PCP assignment (see the Da Vinci
Member Attribution guide). Here we simply attribute the first N living Synthea
members, which is enough to show the mechanics.

Usage (inside the gateway container):
    python create_attribution_group.py            # 10 members
    python create_attribution_group.py 5
"""
import os
import sys

import httpx

HAPI = os.getenv("HAPI_BASE_URL", "http://localhost:8080/fhir").rstrip("/")
# Must match "groups" for the provider-demo client in app/config.py.
GROUP_ID = os.getenv("ATTRIBUTION_GROUP_ID", "attributed-provider-demo")
JSON = {"Accept": "application/fhir+json", "Content-Type": "application/fhir+json"}


def main(count: int):
    with httpx.Client(timeout=120) as client:
        r = client.get(f"{HAPI}/Patient", headers=JSON,
                       params={"deceased": "false", "_sort": "_id", "_count": str(count), "_elements": "name"})
        r.raise_for_status()
        patients = [e["resource"] for e in r.json().get("entry") or []]
        if not patients:
            sys.exit("No patients in HAPI yet. Load the Synthea data first.")

        group = {
            "resourceType": "Group", "id": GROUP_ID,
            "type": "person", "actual": True, "active": True,
            "name": "Members attributed to Demo provider group practice",
            "member": [{"entity": {"reference": f"Patient/{p['id']}"}} for p in patients],
        }
        # PUT with a fixed id: running this again replaces the list instead of adding a second Group.
        r = client.put(f"{HAPI}/Group/{GROUP_ID}", json=group, headers=JSON)
        r.raise_for_status()

    print(f"Group/{GROUP_ID} now lists {len(patients)} attributed members:")
    for p in patients:
        name = (p.get("name") or [{}])[0]
        print(f"  Patient/{p['id']}  {' '.join(name.get('given') or [])} {name.get('family', '')}")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 10)
