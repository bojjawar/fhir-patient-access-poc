"""Demo NEW payer backend: asks the member's previous plan for their history (Payer-to-Payer).

The story: a member has just enrolled with "Demo new health plan" and ticked the
box "yes, fetch my records from my previous plan". This script is the new plan's
server acting on that opt-in.

  keygen    make a key pair and hand the PUBLIC key to the previous payer.
  request   1. get a system token (signed JWT, same as the provider client)
            2. POST Patient/$member-match with the member's details, their old
               member ID and the Consent they signed
            3. GET Patient/{id}/$everything, following the paging links
            Add a member number (1-30) to pick a different demo member.

Usage:
    docker compose --profile tools run --rm payer-client keygen
    docker compose --profile tools run --rm payer-client request
    docker compose --profile tools run --rm payer-client request 5
"""
import collections
import datetime
import json
import os
import sys
import time
import uuid

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

FHIR_PUBLIC = os.getenv("FHIR_BASE_PUBLIC", "http://localhost:8000/fhir").rstrip("/")
FHIR_INTERNAL = os.getenv("FHIR_BASE_INTERNAL", FHIR_PUBLIC).rstrip("/")
CLIENT_ID = os.getenv("CLIENT_ID", "payer-demo")
PRIVATE_KEY_PATH = os.getenv("PRIVATE_KEY_PATH", "/keys/private-key.pem")
JWKS_PATH = os.getenv("JWKS_PATH", f"/data/payer/{CLIENT_ID}.jwks.json")
OUTPUT_DIR = os.getenv("OUTPUT_DIR", "/data/payer/received")
KEY_ID = f"{CLIENT_ID}-key-1"

# Organisation identifiers, as they appear in the member's consent. They must
# match what the previous payer has on record (gateway/app/config.py).
NPI = "http://hl7.org/fhir/sid/us-npi"
NEW_PAYER = {"system": NPI, "value": os.getenv("NEW_PAYER_NPI", "1999999984")}     # us
OLD_PAYER = {"system": NPI, "value": os.getenv("OLD_PAYER_NPI", "1888888885")}     # them

# DEMO ONLY. A real new payer learns the member's name, birth date and old member
# ID from its own enrollment form. We have no enrollment system, so we read one
# sample member straight from the unsecured HAPI port to play that part.
ENROLLMENT_SOURCE = os.getenv("ENROLLMENT_SOURCE", "http://hapi:8080/fhir").rstrip("/")
MEMBER_ID_SYSTEM = "https://github.com/synthetichealth/synthea"

PUBLIC_ROOT, INTERNAL_ROOT = FHIR_PUBLIC.removesuffix("/fhir"), FHIR_INTERNAL.removesuffix("/fhir")


def internal(url: str) -> str:
    """Inside Docker the gateway is http://gateway:8000, not localhost."""
    return url.replace(PUBLIC_ROOT, INTERNAL_ROOT, 1)


# ---------------------------------------------------------------- keygen + token

def keygen():
    if os.path.exists(PRIVATE_KEY_PATH):
        with open(PRIVATE_KEY_PATH, "rb") as f:
            private = serialization.load_pem_private_key(f.read(), password=None)
        print(f"Using the existing private key at {PRIVATE_KEY_PATH}")
    else:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        os.makedirs(os.path.dirname(PRIVATE_KEY_PATH), exist_ok=True)
        with open(PRIVATE_KEY_PATH, "wb") as f:
            f.write(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
        print(f"Created a new private key at {PRIVATE_KEY_PATH} (it never leaves this container's volume)")
    jwk = {**json.loads(RSAAlgorithm.to_jwk(private.public_key())), "kid": KEY_ID, "use": "sig", "alg": "RS384"}
    os.makedirs(os.path.dirname(JWKS_PATH), exist_ok=True)
    with open(JWKS_PATH, "w", encoding="utf-8") as f:
        json.dump({"keys": [jwk]}, f, indent=2)
    print(f"Wrote the public key set to {JWKS_PATH} for the previous payer to trust")


def get_token(http: httpx.Client) -> dict:
    if not os.path.exists(PRIVATE_KEY_PATH):
        sys.exit("No private key yet. Run the 'keygen' command first.")
    with open(PRIVATE_KEY_PATH, "rb") as f:
        private = serialization.load_pem_private_key(f.read(), password=None)
    token_endpoint = http.get(f"{FHIR_INTERNAL}/.well-known/smart-configuration").raise_for_status().json()["token_endpoint"]
    now = int(time.time())
    assertion = jwt.encode(
        {"iss": CLIENT_ID, "sub": CLIENT_ID, "aud": token_endpoint, "exp": now + 120, "jti": uuid.uuid4().hex},
        private, algorithm="RS384", headers={"kid": KEY_ID})
    r = http.post(internal(token_endpoint), data={
        "grant_type": "client_credentials", "scope": "system/*.read",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": assertion})
    if r.status_code != 200:
        sys.exit(f"Token request failed: HTTP {r.status_code} {r.text}")
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


# ---------------------------------------------------------------- the request

def enrollment_record(http: httpx.Client, number: int) -> dict:
    """What the member told us when enrolling (demo stand-in, see ENROLLMENT_SOURCE)."""
    r = http.get(f"{ENROLLMENT_SOURCE}/Patient", params={"_sort": "_id", "_count": "1", "_offset": str(number - 1)})
    entries = r.raise_for_status().json().get("entry") or []
    if not entries:
        sys.exit(f"There is no demo member number {number}.")
    p = entries[0]["resource"]
    name = next((n for n in p.get("name") or [] if n.get("use") == "official"), (p.get("name") or [{}])[0])
    member_id = next(i["value"] for i in p.get("identifier") or [] if i.get("system") == MEMBER_ID_SYSTEM)
    return {"family": name.get("family"), "given": (name.get("given") or [""])[0],
            "birthDate": p.get("birthDate"), "gender": p.get("gender"), "old_member_id": member_id}


def build_consent() -> dict:
    """The member's opt-in: 'my previous plan may disclose my records to my new plan', valid one year."""
    today = datetime.date.today()

    def actor(role_code: str, display: str, org: dict) -> dict:
        return {"role": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/v3-ParticipationType"
                                     if role_code == "IRCP" else "http://terminology.hl7.org/CodeSystem/provenance-participant-type",
                                     "code": role_code}]},
                "reference": {"identifier": org, "display": display}}

    return {
        "resourceType": "Consent", "status": "active",
        "scope": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/consentscope", "code": "patient-privacy"}]},
        "category": [{"coding": [{"system": "http://terminology.hl7.org/CodeSystem/v3-ActCode", "code": "IDSCL"}]}],
        "patient": {"reference": "Patient/new-plan-member-1"},     # our own id for the member; the old payer ignores it
        "dateTime": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "policy": [{"uri": "http://hl7.org/fhir/us/davinci-hrex/StructureDefinition-hrex-consent.html#regular"}],
        "provision": {
            "type": "permit",
            "period": {"start": today.isoformat(), "end": (today + datetime.timedelta(days=365)).isoformat()},
            "actor": [actor("performer", "Demo Health Plan (previous payer)", OLD_PAYER),
                      actor("IRCP", "Demo new health plan (recipient)", NEW_PAYER)],
            "action": [{"coding": [{"system": "http://terminology.hl7.org/CodeSystem/consentaction", "code": "disclose"}]}],
        },
    }


def request(number: int = 1):
    with httpx.Client(timeout=300) as http:
        member = enrollment_record(http, number)
        print(f"Member enrolled with us: {member['given']} {member['family']}, born {member['birthDate']}, "
              f"old member ID {member['old_member_id'][:8]}...")

        auth, token_time = get_token(http), time.time()
        print("1. Got a system token (signed JWT, private_key_jwt)")

        body = {"resourceType": "Parameters", "parameter": [
            {"name": "MemberPatient", "resource": {
                "resourceType": "Patient", "name": [{"family": member["family"], "given": [member["given"]]}],
                "birthDate": member["birthDate"], "gender": member["gender"]}},
            {"name": "CoverageToMatch", "resource": {
                "resourceType": "Coverage", "status": "active", "subscriberId": member["old_member_id"],
                "beneficiary": {"reference": "Patient/new-plan-member-1"}, "payor": [{"identifier": OLD_PAYER}]}},
            {"name": "Consent", "resource": build_consent()}]}
        r = http.post(f"{FHIR_INTERNAL}/Patient/$member-match", json=body, headers=auth)
        if r.status_code != 200:
            sys.exit(f"2. $member-match was refused: HTTP {r.status_code} {r.text}")
        patient_ref = next(p["valueReference"]["reference"] for p in r.json()["parameter"] if p["name"] == "MemberId")
        print(f"2. $member-match succeeded: the previous payer knows this member as {patient_ref}")

        url, counts, pages, with_amounts = f"{FHIR_PUBLIC}/{patient_ref}/$everything?_count=200", collections.Counter(), 0, 0
        os.makedirs(OUTPUT_DIR, exist_ok=True)
        path = os.path.join(OUTPUT_DIR, f"member-{number}.ndjson")
        with open(path, "w", encoding="utf-8") as f:
            while url:
                if time.time() - token_time > 240:      # system tokens last 5 minutes: sign a new assertion
                    auth, token_time = get_token(http), time.time()
                r = http.get(internal(url), headers=auth)
                if r.status_code != 200:
                    sys.exit(f"3. Data request was refused: HTTP {r.status_code} {r.text}")
                bundle, pages = r.json(), pages + 1
                for entry in bundle.get("entry") or []:
                    res = entry["resource"]
                    counts[res["resourceType"]] += 1
                    with_amounts += int("payment" in res or "total" in res)
                    f.write(json.dumps(res) + "\n")
                url = next((link["url"] for link in bundle.get("link") or [] if link["relation"] == "next"), None)
        print(f"3. Received {sum(counts.values())} resources in {pages} page(s), saved to {path}:")
        for rtype, n in sorted(counts.items()):
            print(f"   {rtype:28} {n:>6}")
        print(f"   Claims or EOBs that still carry cost amounts: {with_amounts}")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "keygen":
        keygen()
    elif command == "request":
        request(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    else:
        sys.exit(__doc__)
