"""Append-only JSON-lines audit log + a simple usage summary.

Every FHIR call is logged with the client, member, scopes and outcome. The
same log feeds the Patient Access usage metrics CMS asks payers to report.
"""
import json
import os
import time
from collections import defaultdict


class AuditLog:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def record(self, **fields):
        fields = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **fields}
        line = json.dumps(fields, default=str)
        print(line, flush=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def summary(self) -> dict:
        calls = 0
        members_by_client = defaultdict(set)
        by_type = defaultdict(int)
        exports_by_client = defaultdict(int)
        p2p_members = defaultdict(set)
        pa_decisions = defaultdict(int)
        denied = 0
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if e.get("event") != "fhir_request":
                        continue
                    calls += 1
                    if e.get("status", 500) >= 400:
                        denied += 1
                    if e.get("client_id") and e.get("patient"):
                        members_by_client[e["client_id"]].add(e["patient"])
                    rtype = (e.get("path") or "").split("/")[0] or "(paging)"
                    by_type[rtype] += 1
                    # Provider Access: a kick-off is the one audit line that has both
                    # a `job` and a `group`.
                    if e.get("job") and e.get("group") and e.get("status") == 202:
                        exports_by_client[e.get("client_id")] += 1
                    # Payer-to-Payer: members whose data actually went to another payer.
                    if e.get("role") == "payer" and e.get("member") and e.get("status") == 200 \
                            and "entries" in e:
                        p2p_members[e.get("client_id")].add(e["member"])
                    # Prior authorization: how requests were decided when submitted.
                    # (CMS asks payers to publish approval and denial rates.)
                    if e.get("path") == "Claim/$submit" and e.get("decision"):
                        pa_decisions[e["decision"]] += 1
        return {
            "total_calls": calls,
            "error_or_denied_calls": denied,
            "unique_members_by_app": {k: len(v) for k, v in members_by_client.items()},
            "calls_by_resource_type": dict(by_type),
            "bulk_exports_by_provider": dict(exports_by_client),
            "members_sent_to_payer": {k: len(v) for k, v in p2p_members.items()},
            "prior_auth_decisions_at_submission": dict(pa_decisions),
        }
