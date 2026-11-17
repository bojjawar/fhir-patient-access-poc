"""Load Synthea FHIR R4 transaction bundles into HAPI.

Order matters: Synthea's patient bundles use conditional references to the
organizations and practitioners in the hospital/practitioner bundles, so those
are loaded first.

Usage (inside the gateway container):
    python load_synthea.py /data/output/fhir

Options (used by the AWS loader task, see deploy/aws):
    --wait            wait up to 10 minutes for HAPI to start answering first
    --skip-if-loaded  do nothing if HAPI already has patients (loading twice
                      would create every patient twice)
"""
import glob
import os
import sys
import time

import httpx

HAPI = os.getenv("HAPI_BASE_URL", "http://localhost:8080/fhir").rstrip("/")


def wait_for_hapi(client: httpx.Client, minutes: int = 10):
    deadline = time.time() + minutes * 60
    while True:
        try:
            if client.get(f"{HAPI}/metadata", timeout=30).status_code == 200:
                print("HAPI is up.")
                return
        except httpx.HTTPError:
            pass
        if time.time() > deadline:
            sys.exit(f"HAPI did not answer at {HAPI} within {minutes} minutes.")
        print("Waiting for HAPI to start...")
        time.sleep(15)


def patient_count(client: httpx.Client) -> int:
    r = client.get(f"{HAPI}/Patient", params={"_summary": "count"}, headers={"Accept": "application/fhir+json"})
    r.raise_for_status()
    return int(r.json().get("total", 0))


def main(folder: str, wait: bool = False, skip_if_loaded: bool = False):
    files = sorted(glob.glob(os.path.join(folder, "*.json")))
    if not files:
        sys.exit(f"No bundles in {folder}. Run: docker compose --profile tools run --rm synthea")
    first = [f for f in files if os.path.basename(f).startswith(("hospitalInformation", "practitionerInformation"))]
    ordered = first + [f for f in files if f not in first]

    ok = failed = 0
    with httpx.Client(timeout=600) as client:
        if wait:
            wait_for_hapi(client)
        if skip_if_loaded:
            count = patient_count(client)
            if count:
                print(f"HAPI already has {count} patients: nothing to load.")
                return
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
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    main(args[0] if args else "/data/output/fhir",
         wait="--wait" in sys.argv, skip_if_loaded="--skip-if-loaded" in sys.argv)
