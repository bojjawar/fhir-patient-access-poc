"""Load Synthea FHIR R4 transaction bundles into HAPI.

Order matters: Synthea's patient bundles use conditional references to the
organizations and practitioners in the hospital/practitioner bundles, so those
are loaded first.

Usage (inside the gateway container):
    python load_synthea.py /data/output/fhir
"""
import glob
import os
import sys
import time

import httpx

HAPI = os.getenv("HAPI_BASE_URL", "http://localhost:8080/fhir").rstrip("/")


def main(folder: str):
    files = sorted(glob.glob(os.path.join(folder, "*.json")))
    if not files:
        sys.exit(f"No bundles in {folder}. Run: docker compose --profile tools run --rm synthea")
    first = [f for f in files if os.path.basename(f).startswith(("hospitalInformation", "practitionerInformation"))]
    ordered = first + [f for f in files if f not in first]

    ok = failed = 0
    with httpx.Client(timeout=600) as client:
        for i, path in enumerate(ordered, 1):
            name = os.path.basename(path)
            with open(path, "rb") as f:
                body = f.read()
            start = time.time()
            r = client.post(HAPI, content=body, headers={"Content-Type": "application/fhir+json"})
            if r.status_code < 300:
                ok += 1
                print(f"[{i}/{len(ordered)}] loaded {name} ({time.time() - start:.1f}s)")
            else:
                failed += 1
                print(f"[{i}/{len(ordered)}] FAILED {name}: HTTP {r.status_code} {r.text[:300]}")
    print(f"Done: {ok} loaded, {failed} failed.")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/data/output/fhir")
