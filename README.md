# Payer Patient Access API: FHIR + SMART on FHIR POC

A working proof of concept for the **CMS-0057-F Patient Access API**: a health plan exposes claims and clinical data for its members as HL7 FHIR R4, and member-chosen third-party apps get access through **SMART on FHIR** (OAuth2 authorization code + PKCE). All data is synthetic, from [Synthea](https://github.com/synthetichealth/synthea).

## What it shows

- **FHIR R4 data layer:** HAPI FHIR on Postgres, loaded with synthetic members, claims (`ExplanationOfBenefit`), conditions, encounters, observations and more.
- **SMART on FHIR authorization:** discovery (`.well-known/smart-configuration`), standalone launch, PKCE S256, patient context, scope enforcement (SMART v1 and v2 syntax), refresh-token rotation and an OpenID `id_token` with `fhirUser`.
- **Member data isolation:** every request is rewritten so it can only reach the signed-in member's data. As a second line of defense, every response is checked again before it leaves the gateway.
- **Audit and metrics:** every call is written to a JSON-lines audit log. An admin endpoint rolls it up into the usage numbers CMS asks payers to report (unique members per app).
- **Demo member app:** a third-party "health wallet" app that connects to the payer and shows the member's claims and conditions.
- **Provider Access API (Phase 2):** a provider's backend system authenticates with a signed JWT (**SMART Backend Services**, `client_credentials` + `private_key_jwt`) and bulk-exports the members attributed to it with `Group/{id}/$export` (FHIR Bulk Data, NDJSON).

## Architecture (C4 container view)

```mermaid
flowchart TB
    member([Member]) -->|uses| app[Member app<br/>FastAPI :8501]
    app -->|SMART auth + FHIR calls| gw
    prov[Provider backend<br/>provider-client] -->|signed JWT + bulk export| gw
    subgraph platform[Payer FHIR platform]
        gw[SMART gateway :8000<br/>auth server · policy · audit]
        hapi[(HAPI FHIR R4 :8080)]
        db[(Postgres)]
        gw -->|filtered reads| hapi --> db
    end
    synthea[Synthea generator] -->|transaction bundles| hapi
```

| Container | Role in a real payer stack |
|---|---|
| `gateway` (auth part) | Member IdP + SMART authorization server (in production: Okta, Cognito, Keycloak with SMART extensions) |
| `gateway` (FHIR part) | API gateway + policy enforcement point |
| `hapi` + `db` | FHIR server / clinical data repository (in production: HealthLake, Azure Health Data Services, or a vendor FHIR server) |
| `synthea` | Stands in for the integration layer that maps MMIS / claims / UM data to FHIR |
| `member-app` | A third-party app the member chooses |
| `provider-client` | A provider organisation's backend (EHR or population-health system) pulling data for its attributed patients |

## Run it

Prerequisites: Docker Desktop with about 8 GB of RAM free.

```bash
# 1. Start the stack. HAPI takes 1–2 minutes to start the first time.
docker compose up -d --build
docker compose logs -f hapi        # wait for "Started Application", then Ctrl+C

# 2. Generate 25 synthetic members (writes to ./data/output/fhir)
docker compose --profile tools run --rm synthea

# 3. Load them into HAPI (hospitals and practitioners first, then members)
docker compose exec gateway python load_synthea.py /data/output/fhir

# 4. Open the member app, connect, pick a member, password: demo
open http://localhost:8501         # or paste into your browser
```

## Provider Access API (Phase 2)

The member flow above needs a person to sign in. The Provider Access API has no person: a provider organisation's server asks the payer for the data of **the members attributed to it**. Two standards do the work.

**SMART Backend Services** (who is calling):

1. The provider makes a key pair and registers only the **public** key with the payer. There is no shared secret.
2. To get a token it signs a short-lived JWT (the "client assertion") with its private key and posts it to `/auth/token` with `grant_type=client_credentials`.
3. The gateway checks the signature against the registered key, and that the assertion was made for this token endpoint, expires within 5 minutes and has not been used before. It then issues a 5-minute **system token** with `system/*.read`. There is no `patient` claim and no refresh token.

**FHIR Bulk Data** (what it gets):

1. **Kick-off:** `GET /fhir/Group/{id}/$export` with `Prefer: respond-async` returns `202` and a status URL.
2. **Status:** poll the status URL. `202` means still working; `200` returns a manifest listing the output files.
3. **Download:** each file is NDJSON, one resource per line.

Run it (after the member data is loaded):

```bash
# 1. The payer builds the attribution list: a Group of 10 members
docker compose exec gateway python create_attribution_group.py

# 2. The provider makes its key pair and hands over the public key
docker compose --profile tools run --rm provider-client keygen

# 3. The provider authenticates and exports its attributed members
docker compose --profile tools run --rm provider-client export
# or only some types:
docker compose --profile tools run --rm provider-client export Patient,Condition
```

Files land in `./data/provider/export`. With the seeded Synthea data this is 26 files and about 7,000 resources for the 10 attributed members.

## Screenshots

Taken from the stack running locally with 30 synthetic Synthea members loaded.

**1. The third-party member app, before connecting**

![Member app home page](docs/screenshots/01-member-app-home.png)

**2. The payer's sign-in and consent page.** The app redirects here (SMART standalone launch). The member signs in and sees the scopes the app is asking for.

![Payer sign-in and consent page](docs/screenshots/02-payer-sign-in.png)

**3. Back in the app: the member's claims,** read from `ExplanationOfBenefit` with the access token.

![Member claims](docs/screenshots/03-member-claims.png)

**4. The member's conditions,** from the same page.

![Member conditions](docs/screenshots/04-member-conditions.png)

**5. Usage metrics from the audit log** (`/admin/metrics`, response shown pretty-printed).

![Usage metrics](docs/screenshots/05-usage-metrics.png)

## Try the API by hand

```bash
# Discovery (public)
curl -s http://localhost:8000/fhir/.well-known/smart-configuration | jq
curl -s http://localhost:8000/fhir/metadata | jq '.rest[0].security'

# Without a token
curl -i http://localhost:8000/fhir/Patient          # 401

# With a token: copy access_token from the gateway logs (event "token_issued"
# shows who and what scope). Or add a debug print to the member app.
TOKEN=...
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/fhir/ExplanationOfBenefit?_count=5 | jq '.entry[].resource.id'

# Try to reach another member: returns 404, not their data
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:8000/fhir/Patient/<another-id>
curl -s -H "Authorization: Bearer $TOKEN" "http://localhost:8000/fhir/Condition?patient=Patient/<another-id>" | jq '.entry[].resource.subject'

# Usage metrics from the audit log
curl -s -H "X-Admin-Key: change-me" http://localhost:8000/admin/metrics | jq
```

## Tests

The gateway has 56 tests. They cover the full login flow, PKCE, code reuse, refresh rotation, scope limits, cross-member access attempts and the response filter, and for the Provider Access API: client assertion checks, replay, scope limits, the export flow, the per-line cohort filter and cross-provider access attempts. They run against a fake HAPI, so Docker isn't needed:

```bash
cd gateway
pip install -r requirements.txt pytest
python -m pytest -q
```

## Security rules (and where they live)

All rules are in `gateway/app/policy.py`:

1. **Read-only:** anything other than GET returns 405.
2. **Pinned searches:** the client can't set `patient`, `subject`, `beneficiary` or `_id`. The gateway sets them from the token's `patient` claim.
3. **Reads of another member's resources return 404,** so a client can't confirm that another member exists.
4. **`_has` and `_revinclude` are refused,** because they can pull in other members' data.
5. **Response filter:** every returned resource is checked against the member's compartment, including paging and `$everything`.
6. **Scopes:** `patient/*.read`, `patient/ExplanationOfBenefit.read`, SMART v2 `patient/Condition.rs`, and so on. `$everything` requires `patient/*.read`.

Provider Access adds the same two ideas for a group instead of one member (rules in `policy.py`, token checks in `auth.py`):

7. **Two kinds of token that never mix:** a member token (has a `patient` claim) can't use bulk export, and a system token (no `patient` claim) can do nothing except `Group/{id}/$export`, its status and its files.
8. **Client authentication:** `private_key_jwt` only, RS384 or ES384, `aud` must be this token endpoint, lifetime at most 5 minutes, each `jti` accepted once. Every failure returns the same generic `invalid_client`; the real reason goes to the audit log.
9. **Pinned export:** a provider can only export its own attribution Group, and the gateway always sends HAPI an explicit `_type` list limited by the token's scopes. Only `_type`, `_since` and `_outputFormat` are accepted.
10. **Per-line check:** every line of every output file must be a requested type and belong to a member who was on the attribution list at kick-off, or it is dropped and counted in the audit log.
11. **Another provider's group, job or file returns 404,** the same way another member's record does.

## POC shortcuts (deliberate)

- Member sign-in is mocked: pick a Synthea member and use the demo password. A real payer uses its member identity provider and identity proofing.
- Auth codes and refresh tokens are kept in memory, so they're lost on restart. The signing key persists in a Docker volume.
- HAPI is exposed on `:8080` without auth so you can load and inspect data. Never do this outside a laptop.
- No CARIN Blue Button or PDex profile validation yet. Synthea's EOBs are close to CARIN but not conformant.
- Provider registration is a JWKS file in `./data/provider` that the gateway reads. A real payer registers a `jwks_uri` over TLS after vetting the organisation.
- The attribution Group is just the first 10 living members. Real attribution comes from claims and PCP assignment (Da Vinci Member Attribution), and members can opt out of provider access.
- Export jobs are tracked in memory, so a gateway restart forgets them. Cancelling a job with `DELETE` is not supported, which keeps the API strictly read-only.

## Roadmap

- **Phase 2 (done):** Provider Access API with SMART Backend Services (`client_credentials` + signed JWT) and a bulk `$export` of attributed members. Still open: member opt-out, and a real attribution process.
- **Phase 3:** Payer-to-Payer exchange, with member opt-in stored as FHIR `Consent`.
- **Phase 4:** Prior authorization (Da Vinci CRD / DTR / PAS).
- **AWS deployment:** ECS Fargate or EC2, RDS Postgres, API Gateway or ALB, and Cognito as the member IdP.
