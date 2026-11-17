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
  - `app/prior_auth.py`: Prior Authorization API (Phase 4), for provider clients: CDS Hooks `/cds-services/prior-auth-check`, `GET Questionnaire/{id}`, `POST Claim/$submit`, `POST Claim/$inquire`.
  - `app/pa_rules.py`: prior authorization **business** rules as pure functions and data: which services need it, the documentation Questionnaires, and how a request is decided. Not access control; that stays in `policy.py`.
  - `app/idp.py`: member sign-in through Amazon Cognito (Phase 5, `LOGIN_MODE=cognito`): redirect to Cognito, `/auth/cognito/callback` (code exchange, `id_token` check, account-to-Patient link), consent screen, `/auth/consent`.
  - `app/audit.py`: JSON-lines audit log and `/admin/metrics` summary.
  - `load_synthea.py`: posts Synthea bundles to HAPI (hospital and practitioner bundles first). `--wait` and `--skip-if-loaded` are used by the AWS loader task.
  - `create_attribution_group.py`: creates `Group/attributed-provider-demo` in HAPI (the demo provider's attribution list).
  - `p2p_consents.py`: lists or withdraws the Payer-to-Payer consents on file in HAPI.
  - `review_prior_auth.py`: the payer's reviewer. Lists prior authorizations and approves or denies pended ones.
  - `tests/`: pytest against a fake HAPI (`httpx.MockTransport`). There are 126 tests and all must pass. `test_provider_access.py` covers Phase 2, `test_payer_to_payer.py` Phase 3, `test_prior_auth.py` Phase 4, `test_cognito_login.py` Phase 5.
- `member-app/`: a demo third-party app (FastAPI, server-side PKCE flow), on `:8501`.
- `provider-client/`: a demo provider backend (CLI, compose profile `tools`). `keygen` makes its key pair; `export` gets a system token with `private_key_jwt` and runs a bulk export. `prior-auth [patient-id]` and `inquire <id>` run the Phase 4 flow.
- `payer-client/`: a demo NEW payer backend (CLI, compose profile `tools`). `keygen`, then `request [n]` runs token, `$member-match` with a Consent, and `$everything`.
- `deploy/aws/`: Phase 5. Terraform (`*.tf`) for VPC, RDS, ECS Fargate, Cloud Map, API Gateway, Cognito and SSM secrets; `loader.Dockerfile` (the local Synthea files in an image); `manage.py` (check, up, load-data, add-member, status, stop, start, down).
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
# Prior Authorization API (Phase 4)
docker compose --profile tools run --rm provider-client prior-auth
docker compose exec gateway python review_prior_auth.py list
# AWS (Phase 5), from the repository root
python deploy/aws/manage.py check
python deploy/aws/manage.py up
python deploy/aws/manage.py load-data
python deploy/aws/manage.py stop
```

## Security invariants: do not break these
1. A member's token can only ever return that member's data. Searches on compartment types get `patient=Patient/{token.patient}` injected, and any client-supplied `patient`, `subject`, `beneficiary` or `_id` is stripped.
2. Every response goes through `resource_visible` / `filter_bundle` before it's returned (defense in depth).
3. Reads of another member's resources return **404**, not 403.
4. The API is read-only (405 for anything else), with exactly three exceptions, each a named operation for one client role: `POST Patient/$member-match` for role `payer` (see 11), and `POST Claim/$submit` and `POST Claim/$inquire` for role `provider` (see 16). No plain create, update or delete exists for anyone. `_has` and `_revinclude` are rejected.
5. PKCE S256 is mandatory, auth codes are single use, refresh tokens rotate, and `aud` must equal the FHIR base.
6. Any new resource type must be added to `COMPARTMENT_FIELDS` (with its patient reference element) or to `REFERENCE_TYPES`. Unknown types return 403.
7. Member tokens and system tokens never mix. A token with a `patient` claim takes the member path only. A token without one is a system token: it is handled only by `bulk.py`, `p2p.py` or `prior_auth.py`, chosen by the registered backend client's role, and rejected if the client isn't registered. Member login can never grant a `system/` scope, and a backend client can never be granted a `patient/` scope.
8. Backend clients authenticate with `private_key_jwt` only: RS384/ES384, `aud` equal to the token endpoint, lifetime of at most 5 minutes, `jti` single use. All failures return the same generic `invalid_client`. System tokens get no refresh token.
9. A provider can export only a Group listed under its own `groups` in `backend_clients`. Another provider's group, job or file returns **404**. The gateway always sends HAPI an explicit `_type` list, and accepts only `_type`, `_since` and `_outputFormat`.
10. Every line of every export file goes through `export_line_visible` (requested type, and a member on the attribution list read at kick-off) before it's returned. Bulk export contains member data only (`EXPORT_TYPES`), no reference data and no `Consent`.
11. A backend client's `role` decides what its system token may do, and roles never mix: `provider` gets bulk export (`bulk.py`) and prior authorization (`prior_auth.py`, see 16) only, `payer` gets `$member-match` and `Patient/{id}/$everything` only (`p2p.py`). `$member-match` may write exactly one thing: a Consent rebuilt by `stored_consent` from validated fields, never the caller's document as sent.
12. Another payer receives a member's data only while `consent_refusal` returns None for a Consent on file: active, patient-privacy, IDSCL, HRex policy, permit, in effect today, naming us as source and the calling payer as recipient. It is re-read from HAPI on every request including paging. Do not cache it.
13. In `$member-match` the consent is validated before any member lookup, and `match_member` must find exactly one Patient (name, birth date and member ID all agreeing). No match and ambiguous match return the same 422.
14. For another payer, no consent, unknown member, expired consent and withdrawn consent all return **404**. Paging ids are bound to the payer that started them.
15. Claims and EOBs sent to providers or payers go through `redact_financials`. Only the member (Patient Access) sees cost amounts. For a `ClaimResponse` it removes money but keeps the review action.
16. Prior authorization is for provider clients only. `Claim/$submit` needs the scope `system/Claim.c` explicitly (read scopes never allow it); `Claim/$inquire` and `Questionnaire/{id}` need read. `is_prior_auth_path` matches exactly those paths and nothing else.
17. A provider may check coverage (CDS hook) or submit a request only for a member on its own attribution Group, read fresh from HAPI. "Not attributed" and "does not exist" return the identical answer (422 on submit, empty cards on the hook).
18. The stored prior authorization `Claim` is rebuilt by `stored_preauth_claim`: `provider` comes from the token's client, `insurer` is us, and unvalidated fields are dropped. `$inquire` returns a `ClaimResponse` only if `owns_prior_auth` holds for the caller and the response matches the request's patient and id; everything else is **404**.
19. A denial must carry its specific reason (`pa_rules.decide` and `review_prior_auth.py deny` both enforce it). Only pended requests can be decided by the reviewer.
20. With `LOGIN_MODE=cognito` the demo password sign-in does not exist (`POST /auth/authorize` is 404), and `Settings` refuses to start with an unknown mode or incomplete Cognito settings. Never fall back to demo mode.
21. A Cognito sign-in completes only if the state was issued by us, is unexpired (10 minutes), is used once, and comes back with the browser-binding cookie; and the `id_token` passes `verify_id_token` (signature from Cognito's JWKS, issuer, audience, expiry, `token_use=id`, nonce). The member is the Patient named by `custom:fhir_patient`, which must exist; the Cognito app client must never be given write access to that attribute. The consent screen is single use and browser-bound too.
22. In AWS, HAPI and the database are never reachable from the internet: only the API Gateway VPC link reaches the gateway and member app, only the gateway and loader reach HAPI, only HAPI reaches RDS (`deploy/aws/network.tf`). Secrets live in SSM Parameter Store, never in task definitions, images or git.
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
- Prior authorization ids are paired: request `Claim/pa-{x}`, answer `ClaimResponse/par-{x}`, reference `PA-{X}`. `$inquire` relies on that pairing.
- The CDS Hooks endpoints live outside `/fhir` (`/cds-services`), so `prior_auth.py` verifies the bearer token itself there. `GET /cds-services` is public by design (CDS Hooks discovery).
- `ClaimResponse` is in `COMPARTMENT_FIELDS`, so members read their own decisions, and it flows into bulk export and payer-to-payer automatically. Prior authorization `Claim`s sit beside Synthea's ordinary claims; `use == "preauthorization"` tells them apart.
- A provider client needs `organization` in `backend_clients` to use prior authorization, and `system/Claim.c` in its registered `scopes`.
- AWS: everything public goes through API Gateway at `https://<id>.execute-api.<region>.amazonaws.com`. New gateway paths need a route in `deploy/aws/api.tf`, or they fall through to the member app. Requests time out after 30 seconds and responses are capped at 10 MB.
- AWS: backend clients are registered from the local JWKS files (`data/provider`, `data/payer`) at `terraform apply` time. Run `keygen` before `manage.py up`, or run `up` again afterwards.
- AWS: the cloud HAPI is loaded from the same files in the same order, so ids have so far matched the local ones (Agnes is `Patient/1433` in both), but HAPI does not guarantee it. Always use the ids `load-data` prints with `add-member`.
- AWS: the gateway's audit file lives in the container and is lost on restart; CloudWatch Logs (`/ecs/fhir-poc`, 7 days) has the lasting copy. `terraform.tfstate` contains secrets and is git-ignored.
- AWS: a stopped RDS instance is restarted by AWS after 7 days. For long breaks use `manage.py down`.
- AWS credentials: Terraform's AWS provider can't read an `aws login` session, and the credentials that session hands out last about 15 minutes. `manage.py` writes a `credential_process` profile to `deploy/aws/.terraform/aws-cli-bridge.config` (git-ignored, holds only a command) that calls `manage.py _creds`, so Terraform fetches fresh credentials from the CLI as needed. Never print, log or store the credentials. Windows runs `credential_process` via cmd.exe, so the paths in it must not be quoted (and must have no spaces).
- AWS: `manage.py up --yes` passes `-auto-approve` to Terraform; use it only after the owner has approved the plan.
- The gateway's own organisation identifier (`DEFAULT_ORGANIZATION` in `config.py`) and each payer client's `organization` must match the identifiers inside the consent, or `$member-match` returns 422.

## Next steps (owner's roadmap)
1. Done: running end to end locally, with screenshots in the README.
2. Done: Phase 2, Provider Access API (`client_credentials` + `private_key_jwt`, `system/*.read`, attribution `Group`, `Group/{id}/$export`). Still open: member opt-out of provider access, and attribution driven by claims instead of "first 10 members".
3. Done: Phase 3, Payer-to-Payer (`$member-match`, opt-in as FHIR `Consent`, consent-gated `$everything`, cost redaction). Still open: five-year data limit, sensitive-data segmentation, UDAP/mTLS trust between payers.
4. Done: Phase 4, Prior Authorization (CDS Hooks coverage check, Questionnaire, `Claim/$submit`, `Claim/$inquire`, reviewer script, member view). Still open: PAS/X12 conformance, real CRD trust, DTR pre-population, deadline tracking and public metrics.
5. Done: Phase 5, AWS (Terraform in `deploy/aws` for ECS Fargate + RDS + API Gateway + Cognito), deployed to the owner's account in us-east-1 and checked with a provider bulk export through the cloud. Keep costs low: `manage.py stop` when not demoing. Still open: custom domain, WAF, Multi-AZ/backups, S3 links for large exports, remote Terraform state.
