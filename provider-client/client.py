"""Demo provider backend: gets a system token and bulk-exports its attributed members.

This is the "other side" of the Provider Access API: a provider organisation's
server, with no user and no browser. It follows SMART Backend Services:

  keygen   make a key pair. The private key stays here; only the PUBLIC key is
           handed to the payer (written to a JWKS file the gateway reads).
  export   1. sign a short-lived JWT with the private key (the "client assertion")
           2. swap it at the token endpoint for a system access token
           3. kick off Group/{id}/$export, poll until done, download the NDJSON files

Usage:
    docker compose --profile tools run --rm provider-client keygen
    docker compose --profile tools run --rm provider-client export
    docker compose --profile tools run --rm provider-client export Patient,Condition
"""
import collections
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
CLIENT_ID = os.getenv("CLIENT_ID", "provider-demo")
GROUP_ID = os.getenv("GROUP_ID", "attributed-provider-demo")
PRIVATE_KEY_PATH = os.getenv("PRIVATE_KEY_PATH", "/keys/private-key.pem")
JWKS_PATH = os.getenv("JWKS_PATH", f"/data/provider/{CLIENT_ID}.jwks.json")
EXPORT_DIR = os.getenv("EXPORT_DIR", "/data/provider/export")
KEY_ID = f"{CLIENT_ID}-key-1"

PUBLIC_ROOT, INTERNAL_ROOT = FHIR_PUBLIC.removesuffix("/fhir"), FHIR_INTERNAL.removesuffix("/fhir")


def internal(url: str) -> str:
    """Inside Docker the gateway is http://gateway:8000, not localhost (same trick as the member app)."""
    return url.replace(PUBLIC_ROOT, INTERNAL_ROOT, 1)


# ---------------------------------------------------------------- keygen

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

    # "Registration": give the payer our PUBLIC key only.
    jwk = {**json.loads(RSAAlgorithm.to_jwk(private.public_key())), "kid": KEY_ID, "use": "sig", "alg": "RS384"}
    os.makedirs(os.path.dirname(JWKS_PATH), exist_ok=True)
    with open(JWKS_PATH, "w", encoding="utf-8") as f:
        json.dump({"keys": [jwk]}, f, indent=2)
    print(f"Wrote the public key set to {JWKS_PATH} for the payer to trust")


# ---------------------------------------------------------------- export

def get_token(http: httpx.Client, scope: str) -> str:
    if not os.path.exists(PRIVATE_KEY_PATH):
        sys.exit("No private key yet. Run the 'keygen' command first.")
    with open(PRIVATE_KEY_PATH, "rb") as f:
        private = serialization.load_pem_private_key(f.read(), password=None)

    token_endpoint = http.get(f"{FHIR_INTERNAL}/.well-known/smart-configuration").raise_for_status().json()["token_endpoint"]
    now = int(time.time())
    # The assertion says: "I am CLIENT_ID, this is for YOUR token endpoint, valid 2 minutes, use once."
    assertion = jwt.encode(
        {"iss": CLIENT_ID, "sub": CLIENT_ID, "aud": token_endpoint, "exp": now + 120, "jti": uuid.uuid4().hex},
        private, algorithm="RS384", headers={"kid": KEY_ID})
    r = http.post(internal(token_endpoint), data={
        "grant_type": "client_credentials", "scope": scope,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": assertion})
    if r.status_code != 200:
        sys.exit(f"Token request failed: HTTP {r.status_code} {r.text}")
    body = r.json()
    print(f"   Got a system token (scope: {body['scope']}, expires in {body['expires_in']}s)")
    return body["access_token"], time.time() + body["expires_in"]


class Auth:
    """Hands out an Authorization header, signing a new assertion when the token is nearly expired.

    System tokens are short-lived and there is no refresh token: "refreshing" is
    simply proving possession of the private key again.
    """
    def __init__(self, http: httpx.Client, scope: str):
        self.http, self.scope, self.token, self.expires = http, scope, "", 0.0

    def headers(self) -> dict:
        if time.time() > self.expires - 30:
            self.token, self.expires = get_token(self.http, self.scope)
        return {"Authorization": f"Bearer {self.token}"}


def export(types: str = ""):
    with httpx.Client(timeout=300) as http:
        print("1. Authenticating with a signed JWT (private_key_jwt)")
        session = Auth(http, "system/*.read")

        r = http.get(f"{FHIR_INTERNAL}/Group/{GROUP_ID}/$export", params={"_type": types} if types else None,
                     headers={**session.headers(), "Accept": "application/fhir+json", "Prefer": "respond-async"})
        if r.status_code != 202:
            sys.exit(f"Kick-off failed: HTTP {r.status_code} {r.text}")
        status_url = r.headers["Content-Location"]
        print(f"2. Export of Group/{GROUP_ID} accepted. Status URL: {status_url}")

        while True:
            r = http.get(internal(status_url), headers=session.headers())
            if r.status_code != 202:
                break
            wait = int(r.headers.get("Retry-After", "5"))
            print(f"   ...still working ({r.headers.get('X-Progress', '')}); checking again in {wait}s")
            time.sleep(wait)
        if r.status_code != 200:
            sys.exit(f"Export failed: HTTP {r.status_code} {r.text}")
        manifest = r.json()
        print(f"3. Export finished: {len(manifest['output'])} file(s)")

        os.makedirs(EXPORT_DIR, exist_ok=True)
        # File numbers differ from run to run, so clear the last export first.
        # Otherwise old files sit beside new ones and look like part of this export.
        for old in os.listdir(EXPORT_DIR):
            if old.endswith(".ndjson"):
                os.remove(os.path.join(EXPORT_DIR, old))
        counts, members = collections.Counter(), set()
        for i, item in enumerate(manifest["output"], 1):
            path = os.path.join(EXPORT_DIR, f"{item['type']}-{i}.ndjson")
            with http.stream("GET", internal(item["url"]), headers=session.headers()) as resp, \
                    open(path, "w", encoding="utf-8") as f:
                resp.raise_for_status()
                for line in resp.iter_lines():
                    if not line.strip():
                        continue
                    f.write(line + "\n")
                    res = json.loads(line)
                    counts[item["type"]] += 1
                    ref = res["id"] if res["resourceType"] == "Patient" else next(
                        (res[k]["reference"].split("/")[-1] for k in ("patient", "subject", "beneficiary")
                         if isinstance(res.get(k), dict) and "reference" in res[k]), None)
                    members.add(ref)
        print(f"4. Saved to {EXPORT_DIR}:")
        for rtype, n in sorted(counts.items()):
            print(f"   {rtype:28} {n:>7} resources")
        print(f"   {sum(counts.values())} resources in total, for {len(members)} distinct members")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "keygen":
        keygen()
    elif command == "export":
        export(sys.argv[2] if len(sys.argv) > 2 else "")
    else:
        sys.exit(__doc__)
