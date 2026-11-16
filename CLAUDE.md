# CLAUDE.md: guide for Claude Code in this repo

## What this is
A POC of a payer **Patient Access API** (CMS-0057-F) with **SMART on FHIR** authorization, built on synthetic Synthea data. It's a portfolio project for an enterprise architect learning hands-on, so keep the code readable and well commented, and favor clarity over cleverness.

## Layout
- `gateway/`: FastAPI. One service plays two roles:
  - `app/auth.py`: SMART authorization server (discovery, `/auth/authorize`, `/auth/token`, `/auth/jwks`). The member login is a mock (Synthea member + `DEMO_PASSWORD`).
  - `app/fhir_proxy.py`: protected `/fhir/*` endpoint. It checks the bearer JWT, applies policy, calls HAPI, filters the response and writes the audit log.
  - `app/policy.py`: **all authorization rules, as pure functions.** Change rules here and add tests.
  - `app/bulk.py`: Provider Access API (Phase 2). Handles system tokens only: `Group/{id}/$export` kick-off, `$export-poll-status`, and NDJSON download from `Binary/{id}`, with a per-line filter.
  - `app/p2p.py`: Payer-to-Payer API (Phase 3). Handles system tokens of clients with role `payer`: `POST Patient/$member-match` and consent-gated `Patient/{id}/$everything` with paging.
  - `app/audit.py`: JSON-lines audit log and `/admin/metrics` summary.
  - `load_synthea.py`: posts Synthea bundles to HAPI (hospital and practitioner bundles first).
  - `create_attribution_group.py`: creates `Group/attributed-provider-demo` in HAPI (the demo provider's attribution list).
  - `p2p_consents.py`: lists or withdraws the Payer-to-Payer consents on file in HAPI.
  - `tests/`: pytest against a fake HAPI (`httpx.MockTransport`). There are 80 tests and all must pass. `test_provider_access.py` covers Phase 2, `test_payer_to_payer.py` Phase 3.
- `member-app/`: a demo third-party app (FastAPI, server-side PKCE flow), on `:8501`.
- `provider-client/`: a demo provider backend (CLI, compose profile `tools`). `keygen` makes its key pair; `export` gets a system token with `private_key_jwt` and runs a bulk export.
- `payer-client/`: a demo NEW payer backend (CLI, compose profile `tools`). `keygen`, then `request [n]` runs token, `$member-match` with a Consent, and `$everything`.
- `synthea/`: Dockerfile that downloads the Synthea jar. Output goes to `./data/output/fhir`.
- `docker-compose.yml`: db (Postgres 16), hapi (`:8080`), gateway (`:8000`), member-app (`:8501`), and synthea, provider-client and payer-client (profile `tools`).

## Commands
```bash
docker compose up -d --build
docker compose --profile tools run --rm synthea
docker compose exec gateway python load_synthea.py /data/output/fhir
cd gateway && python -m pytest -q
# Provider Access API (Phase 2)
docker compose exec gateway python create_attribution_group.py
docker compose --profile tools run --rm provider-client keygen
docker compose --profile tools run --rm provider-client export
# Payer-to-Payer API (Phase 3)
docker compose --profile tools run --rm payer-client keygen
docker compose --profile tools run --rm payer-client request
docker compose exec gateway python p2p_consents.py list
```

## Security invariants: do not break these
1. A member's token can only ever return that member's data. Searches on compartment types get `patient=Patient/{token.patient}` injected, and any client-supplied `patient`, `subject`, `beneficiary` or `_id` is stripped.
2. Every response goes through `resource_visible` / `filter_bundle` before it's returned (defense in depth).
3. Reads of another member's resources return **404**, not 403.
4. The API is read-only (405 for anything else), with exactly one exception: `POST Patient/$member-match` from a client registered with role `payer` (see 11). `_has` and `_revinclude` are rejected.
5. PKCE S256 is mandatory, auth codes are single use, refresh tokens rotate, and `aud` must equal the FHIR base.
6. Any new resource type must be added to `COMPARTMENT_FIELDS` (with its patient reference element) or to `REFERENCE_TYPES`. Unknown types return 403.
7. Member tokens and system tokens never mix. A token with a `patient` claim takes the member path only. A token without one is handled only by `bulk.py`, and only for a registered backend client. Member login can never grant a `system/` scope, and a backend client can never be granted a `patient/` scope.
8. Backend clients authenticate with `private_key_jwt` only: RS384/ES384, `aud` equal to the token endpoint, lifetime of at most 5 minutes, `jti` single use. All failures return the same generic `invalid_client`. System tokens get no refresh token.
9. A provider can export only a Group listed under its own `groups` in `backend_clients`. Another provider's group, job or file returns **404**. The gateway always sends HAPI an explicit `_type` list, and accepts only `_type`, `_since` and `_outputFormat`.
10. Every line of every export file goes through `export_line_visible` (requested type, and a member on the attribution list read at kick-off) before it's returned. Bulk export contains member data only (`EXPORT_TYPES`), no reference data and no `Consent`.
11. A backend client's `role` decides what its system token may do, and roles never mix: `provider` gets bulk export only (`bulk.py`), `payer` gets `$member-match` and `Patient/{id}/$everything` only (`p2p.py`). `$member-match` may write exactly one thing: a Consent rebuilt by `stored_consent` from validated fields, never the caller's document as sent.
12. Another payer receives a member's data only while `consent_refusal` returns None for a Consent on file: active, patient-privacy, IDSCL, HRex policy, permit, in effect today, naming us as source and the calling payer as recipient. It is re-read from HAPI on every request including paging. Do not cache it.
13. In `$member-match` the consent is validated before any member lookup, and `match_member` must find exactly one Patient (name, birth date and member ID all agreeing). No match and ambiguous match return the same 422.
14. For another payer, no consent, unknown member, expired consent and withdrawn consent all return **404**. Paging ids are bound to the payer that started them.
15. Claims and EOBs sent to providers or payers go through `redact_financials`. Only the member (Patient Access) sees cost amounts.
Add a test for every change to these rules.

## Gotchas
- Inside Docker, the member app calls the gateway at `http://gateway:8000`, but the browser uses `http://localhost:8000`. `internal()` in `member-app/app.py` translates between them.
- HAPI builds paging links from the host the gateway called (`http://hapi:8080/fhir`). `rewrite_urls` rewrites them to the public base, and `GET /fhir?_getpages=...` is proxied.
- HAPI's first start takes 1–2 minutes. The image has no shell or curl, so check readiness with `docker compose logs hapi`.
- Run the gateway with `uvicorn app.main:create_app --factory` (there's no module-level `app`).
- The provider client has the same public/internal host split as the member app. The assertion's `aud` must be the **public** token endpoint (`http://localhost:8000/auth/token`) even though the call goes to `http://gateway:8000`.
- The gateway reads a backend client's public keys from its `jwks_path` on every token request, so `keygen` needs no gateway restart. `./data` is mounted read-only into the gateway.
- Export jobs live in memory (`ExportJobs`). After a gateway restart, old status URLs and file URLs return 404; kick off a new export.
- HAPI answers `Retry-After: 120` while an export runs; the gateway replaces it with 5 seconds.
- `Consent` is in `COMPARTMENT_FIELDS`, so a member can read their own consents with a member token. It is deliberately excluded from `EXPORT_TYPES` and from what another payer receives.
- Payer-to-Payer consents are stored with a fixed id, `p2p-{client_id}-{patient_id}`, so a repeat `$member-match` replaces the consent instead of adding another. Running `payer-client request` again after a withdrawal re-activates it, because the demo client always sends a fresh consent.
- The gateway's own organisation identifier (`DEFAULT_ORGANIZATION` in `config.py`) and each payer client's `organization` must match the identifiers inside the consent, or `$member-match` returns 422.

## Next steps (owner's roadmap)
1. Done: running end to end locally, with screenshots in the README.
2. Done: Phase 2, Provider Access API (`client_credentials` + `private_key_jwt`, `system/*.read`, attribution `Group`, `Group/{id}/$export`). Still open: member opt-out of provider access, and attribution driven by claims instead of "first 10 members".
3. Done: Phase 3, Payer-to-Payer (`$member-match`, opt-in as FHIR `Consent`, consent-gated `$everything`, cost redaction). Still open: five-year data limit, sensitive-data segmentation, UDAP/mTLS trust between payers.
4. Deploy to AWS (ECS Fargate + RDS + Cognito) and keep costs low: stop it when not demoing.
