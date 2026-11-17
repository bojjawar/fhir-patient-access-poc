# Payer Patient Access API: FHIR + SMART on FHIR POC

A working proof of concept for the **CMS-0057-F Patient Access API**: a health plan exposes claims and clinical data for its members as HL7 FHIR R4, and member-chosen third-party apps get access through **SMART on FHIR** (OAuth2 authorization code + PKCE). All data is synthetic, from [Synthea](https://github.com/synthetichealth/synthea).

## What it shows

- **FHIR R4 data layer:** HAPI FHIR on Postgres, loaded with synthetic members, claims (`ExplanationOfBenefit`), conditions, encounters, observations and more.
- **SMART on FHIR authorization:** discovery (`.well-known/smart-configuration`), standalone launch, PKCE S256, patient context, scope enforcement (SMART v1 and v2 syntax), refresh-token rotation and an OpenID `id_token` with `fhirUser`.
- **Member data isolation:** every request is rewritten so it can only reach the signed-in member's data. As a second line of defense, every response is checked again before it leaves the gateway.
- **Audit and metrics:** every call is written to a JSON-lines audit log. An admin endpoint rolls it up into the usage numbers CMS asks payers to report (unique members per app).
- **Demo member app:** a third-party "health wallet" app that connects to the payer and shows the member's claims and conditions.
- **Provider Access API (Phase 2):** a provider's backend system authenticates with a signed JWT (**SMART Backend Services**, `client_credentials` + `private_key_jwt`) and bulk-exports the members attributed to it with `Group/{id}/$export` (FHIR Bulk Data, NDJSON).
- **Payer-to-Payer API (Phase 3):** a member's new health plan finds the member with `$member-match` and receives their history, authorised only by the member's opt-in, which is stored as a FHIR `Consent` and re-checked on every request.
- **Prior Authorization API (Phase 4):** a provider checks whether a service needs prior authorization, reads the documentation requirements, submits the request and gets an answer: approved, denied with a specific reason, or pended for a reviewer. The member sees every decision in the member app.
- **AWS deployment (Phase 5):** Terraform for ECS Fargate, RDS, API Gateway and Cognito, with real member sign-in, HAPI kept private, secrets in Parameter Store, and one command to stop it when not demoing.

## Architecture (C4 model)

Four levels of the [C4 model](https://c4model.com), from the outside in. Colours follow the C4 convention: dark blue for people, blue for this system and its parts, grey for things outside it.

### Level 1: System context

Who uses the payer platform, and through which of the four CMS-0057-F APIs.

```mermaid
flowchart TB
    member(["<b>Member</b><br/>[Person]<br/>Has coverage with the health plan"])
    reviewer(["<b>Utilization reviewer</b><br/>[Person]<br/>Decides pended prior authorizations"])
    app["<b>Third-party member app</b><br/>[External system]<br/>Health wallet the member chooses"]
    ehr["<b>Provider system</b><br/>[External system]<br/>EHR or population health tool at a practice"]
    newplan["<b>New health plan</b><br/>[External system]<br/>Where the member enrols next"]
    platform["<b>Payer FHIR platform</b><br/>[Software system: this POC]<br/>Exposes member, claims and clinical data<br/>through the four CMS-0057-F APIs"]
    idp["<b>Member identity provider</b><br/>[External system: Amazon Cognito]<br/>Member sign-in"]
    core["<b>Core payer systems</b><br/>[External system: Synthea stands in]<br/>Enrolment, claims, clinical and UM data"]

    member -->|"uses"| app
    member -->|"signs in"| idp
    app -->|"Patient Access API<br/>[SMART on FHIR]"| platform
    ehr -->|"Provider Access API<br/>[Bulk FHIR, signed JWT]"| platform
    ehr -->|"Prior Authorization API<br/>[CDS Hooks, FHIR operations]"| platform
    newplan -->|"Payer-to-Payer API<br/>[member-match + Consent]"| platform
    reviewer -->|"decides pended requests"| platform
    platform -->|"delegates sign-in<br/>[OpenID Connect]"| idp
    core -->|"member data<br/>[FHIR R4 bundles]"| platform

    classDef person fill:#08427b,stroke:#052e56,color:#fff
    classDef system fill:#1168bd,stroke:#0b4884,color:#fff
    classDef external fill:#8a8a8a,stroke:#6b6b6b,color:#fff
    class member,reviewer person
    class platform system
    class app,ehr,newplan,idp,core external
```

### Level 2: Containers

What the platform is made of. The same containers run locally (Docker Compose) and on AWS (ECS Fargate).

```mermaid
flowchart TB
    member(["<b>Member</b><br/>[Person]"])
    reviewer(["<b>Utilization reviewer</b><br/>[Person]"])
    app["<b>member-app</b><br/>[Container: Python, FastAPI]<br/>Demo third-party app,<br/>server-side PKCE client"]
    prov["<b>provider-client</b><br/>[Container: Python CLI]<br/>Demo provider backend:<br/>bulk export, prior auth"]
    payer["<b>payer-client</b><br/>[Container: Python CLI]<br/>Demo new payer:<br/>member-match, record transfer"]
    idp["<b>Cognito</b><br/>[External system]<br/>Member sign-in (AWS only)"]
    loader["<b>Synthea + loader</b><br/>[Container: Java, Python]<br/>Generates and loads<br/>synthetic members"]

    subgraph platform["Payer FHIR platform"]
        gw["<b>gateway</b><br/>[Container: Python, FastAPI]<br/>SMART authorization server,<br/>policy enforcement point, audit"]
        hapi["<b>HAPI FHIR</b><br/>[Container: Java, HAPI JPA server]<br/>FHIR R4 store and<br/>bulk export engine"]
        db[("<b>Database</b><br/>[Container: PostgreSQL 16 / RDS]<br/>HAPI's storage")]
        audit[("<b>Audit log</b><br/>[JSON lines / CloudWatch Logs]<br/>Every access decision")]
    end

    member -->|"uses"| app
    member -->|"signs in"| idp
    app -->|"sign-in, token, FHIR reads<br/>[HTTPS, SMART on FHIR]"| gw
    prov -->|"bulk export, prior auth<br/>[HTTPS, signed JWT]"| gw
    payer -->|"member-match, everything<br/>[HTTPS, signed JWT]"| gw
    gw -->|"verifies sign-in<br/>[OpenID Connect]"| idp
    gw -->|"rewritten requests,<br/>filtered responses<br/>[HTTP, FHIR REST]"| hapi
    gw -->|"writes"| audit
    hapi -->|"[JDBC]"| db
    loader -->|"transaction bundles<br/>[FHIR REST]"| hapi
    reviewer -->|"review_prior_auth.py"| hapi

    classDef person fill:#08427b,stroke:#052e56,color:#fff
    classDef container fill:#438dd5,stroke:#2e6295,color:#fff
    classDef external fill:#8a8a8a,stroke:#6b6b6b,color:#fff
    class member,reviewer person
    class gw,hapi,db,audit container
    class app,prov,payer,idp,loader external
    style platform fill:none,stroke:#1168bd,stroke-dasharray:6 4
```

The demo apps are drawn grey because, in a real deployment, they belong to other organisations.

| Container | Role in a real payer stack |
|---|---|
| `gateway` (auth part) | SMART authorization server, delegating member sign-in to the member identity provider (in production: Okta, Cognito, Keycloak with SMART extensions) |
| `gateway` (FHIR part) | API gateway + policy enforcement point |
| `hapi` + `db` | FHIR server / clinical data repository (in production: HealthLake, Azure Health Data Services, or a vendor FHIR server) |
| Cognito | Member identity provider. In production, plus identity proofing before an account is linked to a member |
| `synthea` + loader | Stand in for the integration layer that maps MMIS / claims / UM data to FHIR |
| `member-app` | A third-party app the member chooses |
| `provider-client` | A provider organisation's backend (EHR or population-health system) pulling data for its attributed patients and requesting prior authorization |
| `payer-client` | Another health plan's backend, fetching the history of a member who has just enrolled with it |

### Level 3: Components of the gateway

Where each rule lives. Requests are routed by the kind of token: a member token (it carries a `patient` claim) goes through the member rules; a system token goes to the module for the client's registered role.

```mermaid
flowchart TB
    app["<b>member-app</b><br/>[Container]"]
    backends["<b>provider-client, payer-client</b><br/>[Containers]"]
    idp["<b>Cognito</b><br/>[External system]"]
    hapi[("<b>HAPI FHIR</b><br/>[Container]")]

    subgraph gateway["gateway [Container: Python, FastAPI]"]
        auth["<b>auth.py</b><br/>[Component]<br/>SMART authorize and token:<br/>PKCE, codes, refresh rotation,<br/>signed client assertions"]
        idpc["<b>idp.py</b><br/>[Component]<br/>Cognito sign-in, id_token check,<br/>account-to-member link"]
        proxy["<b>fhir_proxy.py</b><br/>[Component]<br/>FHIR endpoint: verifies the token,<br/>routes by token type"]
        policy["<b>policy.py</b><br/>[Component]<br/>All access rules,<br/>as pure functions"]
        bulk["<b>bulk.py</b><br/>[Component]<br/>Provider Access:<br/>Group bulk export"]
        p2p["<b>p2p.py</b><br/>[Component]<br/>Payer-to-Payer: member-match,<br/>consent-gated record"]
        pa["<b>prior_auth.py</b><br/>[Component]<br/>Prior Authorization: CDS hook,<br/>submit, inquire"]
        rules["<b>pa_rules.py</b><br/>[Component]<br/>Coverage rules and decisions"]
        audit["<b>audit.py</b><br/>[Component]<br/>Audit records and usage metrics"]
    end

    app -->|"authorize, token"| auth
    backends -->|"token<br/>[signed JWT]"| auth
    auth -->|"Cognito mode"| idpc
    idpc -->|"OIDC code flow"| idp
    app -->|"FHIR reads"| proxy
    backends -->|"FHIR operations"| proxy
    backends -->|"CDS hook"| pa
    proxy -->|"member token"| policy
    proxy -->|"provider token"| bulk
    proxy -->|"provider token"| pa
    proxy -->|"payer token"| p2p
    bulk --> policy
    p2p --> policy
    pa --> policy
    pa --> rules
    idpc -.->|"records decisions<br/>(like every component)"| audit
    proxy -->|"FHIR REST"| hapi
    bulk --> hapi
    p2p --> hapi
    pa --> hapi

    classDef component fill:#85bbf0,stroke:#5d82a8,color:#000
    classDef container fill:#438dd5,stroke:#2e6295,color:#fff
    classDef external fill:#8a8a8a,stroke:#6b6b6b,color:#fff
    class auth,idpc,proxy,policy,bulk,p2p,pa,rules,audit component
    class app,backends,hapi container
    class idp external
    style gateway fill:none,stroke:#438dd5,stroke-dasharray:6 4
```

| Component | Responsibility | Security rules it enforces (see "Security rules" below) |
|---|---|---|
| `auth.py` | SMART authorization server for members; token endpoint for backend clients | 6, 8 |
| `idp.py` | Member sign-in through Cognito on AWS | 22, 23, 24 |
| `fhir_proxy.py` | The FHIR endpoint: token check, routing, response filter | 1, 3, 5, 7 |
| `policy.py` | Every access rule, as pure functions with no I/O | 1–6, 9, 10, 12–14, 16, 17, 19 |
| `bulk.py` | Provider Access bulk export | 9, 10, 11, 16 |
| `p2p.py` | Payer-to-Payer exchange | 12–16 |
| `prior_auth.py` | Prior Authorization API | 17–20 |
| `pa_rules.py` | Business rules for prior authorization (not access control) | 21 |
| `audit.py` | Audit log and `/admin/metrics` | records every decision |

### Level 4: Deployment

**Local** (Docker Compose on a laptop):

```mermaid
flowchart LR
    browser(["<b>Browser</b>"])
    subgraph laptop["Laptop: Docker Desktop"]
        app["<b>member-app</b><br/>:8501"]
        gw["<b>gateway</b><br/>:8000"]
        hapi["<b>HAPI FHIR</b><br/>:8080, open for loading<br/>(local only)"]
        db[("<b>Postgres 16</b>")]
        tools["<b>tools profile</b><br/>synthea, provider-client,<br/>payer-client"]
    end
    browser --> app
    browser -->|"sign-in page"| gw
    app --> gw
    gw --> hapi
    hapi --> db
    tools --> gw

    classDef person fill:#08427b,stroke:#052e56,color:#fff
    classDef container fill:#438dd5,stroke:#2e6295,color:#fff
    classDef external fill:#8a8a8a,stroke:#6b6b6b,color:#fff
    class browser person
    class app,gw,hapi,db container
    class tools external
    style laptop fill:none,stroke:#666,stroke-dasharray:6 4
```

**AWS** (Terraform in `deploy/aws`, see Phase 5 below). Only API Gateway faces the internet. Security groups allow exactly the arrows shown inside the VPC.

```mermaid
flowchart TB
    browser(["<b>Member's browser</b>"])
    backends(["<b>Provider and payer backends</b>"])

    subgraph aws["AWS account, us-east-1"]
        apigw["<b>API Gateway HTTP API</b><br/>HTTPS, throttled"]
        cognito["<b>Cognito user pool</b><br/>hosted sign-in"]
        support["<b>ECR</b> · <b>SSM Parameter Store</b> · <b>CloudWatch Logs</b><br/>images, secrets and logs for the tasks"]
        subgraph vpc["VPC, no NAT, no inbound"]
            link["<b>VPC link</b>"]
            map["<b>Cloud Map</b><br/>private DNS fhir-poc.internal"]
            subgraph ecs["ECS Fargate cluster"]
                gw["<b>gateway</b><br/>0.25 vCPU, 0.5 GB"]
                app["<b>member-app</b><br/>0.25 vCPU, 0.5 GB"]
                hapi["<b>HAPI FHIR</b><br/>1 vCPU, 2 GB"]
                loader["<b>loader</b><br/>one-off task"]
            end
            rds[("<b>RDS Postgres 16</b><br/>db.t4g.micro, not public")]
        end
    end

    browser -->|"HTTPS"| apigw
    backends -->|"HTTPS"| apigw
    browser -->|"sign in"| cognito
    apigw --> link
    link -->|"finds tasks via"| map
    link -->|"gateway paths"| gw
    link -->|"everything else"| app
    gw -->|"hapi.fhir-poc.internal:8080"| hapi
    loader --> hapi
    hapi -->|"5432"| rds
    gw -->|"verify id_token"| cognito

    classDef person fill:#08427b,stroke:#052e56,color:#fff
    classDef container fill:#438dd5,stroke:#2e6295,color:#fff
    classDef infra fill:#e8f0fa,stroke:#438dd5,color:#000
    class browser,backends person
    class gw,app,hapi,loader,rds container
    class apigw,cognito,support,link,map infra
    style aws fill:none,stroke:#666,stroke-dasharray:6 4
    style vpc fill:none,stroke:#1168bd,stroke-dasharray:4 4
    style ecs fill:none,stroke:#438dd5
```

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

## Payer-to-Payer API (Phase 3)

When a member moves to a new health plan, the new plan can ask the previous plan for the member's history, **if the member opts in**. In this POC the gateway is the previous payer and `payer-client` plays the new one.

1. **Token.** The new payer authenticates exactly like a provider (signed JWT, `client_credentials`). Its client is registered with the role `payer`, which gives it a different, equally narrow set of permissions.
2. **`POST /fhir/Patient/$member-match`.** The new payer sends three things: the member's details as it knows them, the member's old coverage (their member ID with us), and the **Consent** the member signed.
   - The consent is checked first: active, a disclosure consent, in effect today, naming us as the source and the caller as the recipient.
   - Then the member is matched on family name, first name, birth date, gender and member ID. It must be exactly one person; no match and several matches get the same answer.
   - The consent is filed in HAPI against our Patient, and our id for the member is returned.
3. **`GET /fhir/Patient/{id}/$everything`.** Returns the member's record, page by page. Before every page the gateway re-reads the Consent from HAPI. No active consent naming this payer means `404`.

What the new payer receives has **no cost amounts** (totals, payments, line-item prices and adjudication are removed) and no consent records. CMS excludes remittances and cost-sharing from this API and from Provider Access, so the same redaction now applies to provider bulk exports. The member still sees amounts through the Patient Access API.

Run it:

```bash
# 1. The new payer makes its key pair and hands over the public key
docker compose --profile tools run --rm payer-client keygen

# 2. The new payer requests an enrolling member's history (add a number 1-30 for another member)
docker compose --profile tools run --rm payer-client request

# 3. See the consent on file, then withdraw it: the next request gets 404
docker compose exec gateway python p2p_consents.py list
docker compose exec gateway python p2p_consents.py withdraw <consent-id>
```

The data lands in `./data/payer/received`.

## Prior Authorization API (Phase 4)

Before certain services, a provider must get the payer's approval. CMS-0057-F requires payers to offer this as an API, to decide within 72 hours (expedited) or 7 calendar days (standard), and to give a specific reason for any denial. The steps follow the three Da Vinci guides, using the same provider client and token as Phase 2.

| Step | Guide | Endpoint | What it answers |
|---|---|---|---|
| Check | CRD (CDS Hooks) | `POST /cds-services/prior-auth-check` | Does this order need prior authorization? |
| Document | DTR | `GET /fhir/Questionnaire/{id}` | What documentation does the payer want? |
| Submit | PAS | `POST /fhir/Claim/$submit` | The request, answered at once: approved, denied or pended |
| Inquire | PAS | `POST /fhir/Claim/$inquire` | The current answer to an earlier request |

How a request is decided (`gateway/app/pa_rules.py`):

- **Approved** when the service needs no prior authorization, or when every medical-necessity criterion is met. The answer carries a reference number and a validity period.
- **Denied** when the documentation is complete but a criterion fails. The answer names each failed criterion.
- **Pended** when documentation is missing, or when there is no automated rule for the service. A reviewer at the payer then decides it.

The request (`Claim`) and the answer (`ClaimResponse`) are stored against the member, so the member sees them through the Patient Access API, and they are included in provider bulk exports and payer-to-payer exchange.

Run it (after the attribution Group and the provider key exist, see Phase 2):

```bash
# 1. The provider checks coverage, reads the requirements, and sends three requests
#    for the same patient: one pended, one denied, one approved
docker compose --profile tools run --rm provider-client prior-auth

# 2. The payer's reviewer lists requests and decides the pended one
docker compose exec gateway python review_prior_auth.py list
docker compose exec gateway python review_prior_auth.py approve <request-id>
docker compose exec gateway python review_prior_auth.py deny <request-id> "specific reason"

# 3. The provider asks for the current answer
docker compose --profile tools run --rm provider-client inquire <request-id>
```

Then sign in to the member app as that patient to see the decisions.

## Deploy to AWS (Phase 5)

The same containers run on AWS, defined as Terraform in `deploy/aws`, with real member sign-in through Amazon Cognito. The AWS deployment diagram is in "Architecture (C4 model)", level 4.

| Piece | AWS service | Why this choice |
|---|---|---|
| Front door | API Gateway HTTP API | Free HTTPS address, pay per request, throttled to protect the budget |
| Containers | ECS Fargate | The same images as local, no servers to manage |
| Database | RDS Postgres (`db.t4g.micro`) | Smallest instance, single AZ, no backups: synthetic data only |
| Member sign-in | Cognito user pool | Replaces the demo password; accounts created by an administrator only |
| Secrets | SSM Parameter Store | Database password, admin key, token-signing key and Cognito secret, injected at start |
| Private DNS | Cloud Map | The gateway finds HAPI at `hapi.fhir-poc.internal` |

**Cost.** About $2.50 a day while running (HAPI's container is most of it) and a few dollars a month while stopped (storage only). There is no NAT gateway and no load balancer, which are the usual fixed costs. Stop it whenever you are not demoing.

**Before the first deploy** you need the AWS CLI and Terraform installed and the CLI signed in (`aws login`, `aws configure sso` or `aws configure`; `manage.py` passes the CLI's sign-in on to Terraform and keeps it fresh), plus the local setup from "Run it": the Synthea data in `./data`, and `keygen` run for `provider-client` and `payer-client` so their public keys can be registered.

```bash
# 1. Check tools, sign-in and local files
python deploy/aws/manage.py check

# 2. See what would be created (changes nothing)
python deploy/aws/manage.py plan

# 3. Build and push the images, then create everything (Terraform shows the plan and asks first)
python deploy/aws/manage.py up

# 4. Load the Synthea members into the cloud HAPI (first time only). Prints the cloud patient ids.
python deploy/aws/manage.py load-data

# 5. Give one member a sign-in. Cognito emails a temporary password; you choose your own on first sign-in.
python deploy/aws/manage.py add-member <cloud-patient-id> <your-email>

# 6. URLs and what is running
python deploy/aws/manage.py status
```

Then open the member app URL from `status`, connect, and sign in at Cognito.

Day to day:

```bash
python deploy/aws/manage.py stop     # containers to zero, database stopped
python deploy/aws/manage.py start    # back up; HAPI needs 2-3 minutes
python deploy/aws/manage.py down     # delete everything in AWS
```

AWS restarts a stopped database by itself after 7 days, so for a longer break use `down` and run `up` and `load-data` again later.

To run the demo backends against the cloud, point them at its address. The payer client keeps reading its "enrollment record" from the local HAPI, which works because the cloud was loaded from the same files:

```bash
docker compose --profile tools run --rm -e FHIR_BASE_PUBLIC=<url>/fhir -e FHIR_BASE_INTERNAL=<url>/fhir provider-client export
```

**What changes in the cloud, and why:**

- **Sign-in is real.** `LOGIN_MODE=cognito` switches the demo password off completely. The gateway sends the member to Cognito, checks the returned `id_token` (signature, issuer, audience, expiry, nonce) and links the account to a FHIR Patient through the attribute `custom:fhir_patient`, which only an administrator can set. Then the member sees the same consent screen, and the SMART flow carries on unchanged (`gateway/app/idp.py`).
- **HAPI is private.** Locally it is open on port 8080 for convenience. In AWS only the gateway and the loader can reach it, and the database only accepts HAPI.
- **The signing key is a secret,** not a file, so restarts and new containers keep signing with the same key.
- **The audit log** goes to CloudWatch Logs (`/ecs/fhir-poc`), kept 7 days. The file copy inside the container, which `/admin/metrics` reads, is lost when the container stops.
- **Limits:** API Gateway allows 30 seconds per request and 10 MB per response. Bulk export of the 10 demo members fits; a real payer would hand out S3 links instead.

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

**6. Prior authorizations, as the member sees them:** pended, denied with the reason, and approved with a reference number.

![Member prior authorizations](docs/screenshots/06-member-prior-authorizations.png)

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

The gateway has 126 tests. They cover the full login flow, PKCE, code reuse, refresh rotation, scope limits, cross-member access attempts and the response filter. For the Provider Access API: client assertion checks, replay, scope limits, the export flow, the per-line cohort filter and cross-provider access attempts. For Payer-to-Payer: every consent check, member matching, consent withdrawal and expiry, cost redaction, and that member, provider and payer tokens can't do each other's jobs. For Prior Authorization: every decision outcome, the coverage check, attribution limits, request ownership, and that no other write was opened. For Cognito sign-in: every way an `id_token` can be wrong, sign-in state replay and expiry, the browser binding, and that the demo password is off. They run against a fake HAPI (and a fake Cognito), so Docker isn't needed:

```bash
cd gateway
pip install -r requirements.txt pytest
python -m pytest -q
```

## Security rules (and where they live)

All rules are in `gateway/app/policy.py`:

1. **Read-only:** anything other than GET returns 405. The exceptions are three named operations, each limited to one kind of client: `POST Patient/$member-match` for payer clients (rule 12), and `POST Claim/$submit` and `POST Claim/$inquire` for provider clients (rule 17).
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

Payer-to-Payer (rules in `policy.py`, flow in `p2p.py`):

12. **One narrow write:** `$member-match` is the only POST in the API, and only a client registered as a payer can call it. It can do one thing to stored data: file a consent the gateway has validated and rebuilt. Every other write is still 405 for everyone.
13. **Consent is the authorisation.** Data goes to another payer only while an active `Consent` on file permits disclosure today and names that payer as recipient and us as source. It is re-read from HAPI on every request, so withdrawal takes effect immediately. A consent given to payer A is useless to payer B.
14. **Consent before lookup, and no guessing.** An unacceptable consent is refused before any member search runs. A match needs name, birth date and member ID to agree on exactly one person.
15. **No consent, unknown member, expired and withdrawn all return the same 404.**
16. **No cost amounts leave for other organisations.** Claims and EOBs sent to payers and providers have totals, payments, prices and adjudication removed.

Prior Authorization (access rules in `policy.py`, decisions in `pa_rules.py`, flow in `prior_auth.py`):

17. **Two more named operations, nothing else.** `Claim/$submit` and `Claim/$inquire` are POSTs for provider clients only. Submitting needs the scope `system/Claim.c` explicitly; read scopes are not enough. Plain creates, updates and deletes are still 405.
18. **Only for attributed members.** A provider can check coverage or request authorization only for a member on its attribution list. "Not your member" and "no such member" get the identical answer.
19. **The stored request is rebuilt.** The provider on record comes from the token, the insurer is always us, and only validated fields are kept.
20. **A provider sees only its own requests.** Another provider's request, an ordinary claim and a made-up id are all 404.
21. **A denial always states its specific reason,** whether it comes from the rules or from a reviewer.

Member sign-in on AWS (`idp.py`, Terraform in `deploy/aws`):

22. **No demo password in the cloud.** With `LOGIN_MODE=cognito` the password form returns 404, and the gateway refuses to start if Cognito is only half configured.
23. **The `id_token` is checked in full:** signature against Cognito's published keys, issuer, audience, expiry, `token_use=id`, and the nonce of this sign-in. The sign-in state is single use, expires after 10 minutes and must be finished in the browser that started it (an HttpOnly cookie).
24. **The account-to-member link can only be set by an administrator.** The member is whoever `custom:fhir_patient` names, the app client can read that attribute but not write it, and the Patient must exist.

## POC shortcuts (deliberate)

- Locally, member sign-in is mocked: pick a Synthea member and use the demo password. On AWS it is Cognito, but accounts are linked to members by an administrator; a real payer adds identity proofing before linking.
- The AWS deployment is sized for a demo: one task per service, single-AZ database without backups, no WAF, Terraform state kept locally (it contains secrets and is git-ignored; a team would use an encrypted S3 backend), and the API Gateway address rather than a custom domain.
- Auth codes and refresh tokens are kept in memory, so they're lost on restart. The signing key persists in a Docker volume.
- HAPI is exposed on `:8080` without auth so you can load and inspect data. Never do this outside a laptop.
- No CARIN Blue Button or PDex profile validation yet. Synthea's EOBs are close to CARIN but not conformant.
- Provider registration is a JWKS file in `./data/provider` that the gateway reads. A real payer registers a `jwks_uri` over TLS after vetting the organisation.
- The attribution Group is just the first 10 living members. Real attribution comes from claims and PCP assignment (Da Vinci Member Attribution), and members can opt out of provider access.
- Export jobs are tracked in memory, so a gateway restart forgets them. Cancelling a job with `DELETE` is not supported, which keeps the API strictly read-only.
- Payer-to-Payer trust is the same signed-JWT registration as for providers. Real payers use mutual TLS and UDAP with a trust framework. The consent is modelled on the Da Vinci HRex consent profile but is not validated against it, and nothing checks that the member really signed it.
- Payer-to-Payer returns the whole record. The CMS rule limits it to five years of data and adds prior authorisations, which this POC does not have. Sensitive-data segmentation (the "regular" versus "sensitive" consent policy) is not implemented: both are treated alike.
- The demo new payer reads its "enrollment record" for the member straight from the unsecured HAPI port. A real payer has its own enrollment data.
- Prior authorization uses three hand-written rules and a made-up service code system (real orders use licensed CPT/HCPCS codes). Responses are shaped like Da Vinci PAS but not validated against it, and nothing is translated to the X12 278 transaction that PAS maps to.
- The coverage check is a minimal CDS Hooks `order-sign` service authenticated with the provider's system token. Real CRD has its own JWT-based trust between EHR and payer, more hooks, and structured "coverage information" in the response. DTR here is only "fetch the Questionnaire": no pre-population from the EHR and no CQL.
- One service per request, no attachments, no updates or cancellations of a request. Decision deadlines are recorded in the audit log but nothing enforces or alerts on them. The reviewer is a script.

## Roadmap

- **Phase 2 (done):** Provider Access API with SMART Backend Services (`client_credentials` + signed JWT) and a bulk `$export` of attributed members. Still open: member opt-out, and a real attribution process.
- **Phase 3 (done):** Payer-to-Payer exchange, with member opt-in stored as FHIR `Consent`. Still open: five-year limit, sensitive-data segmentation, UDAP/mTLS trust.
- **Phase 4 (done):** Prior authorization (Da Vinci CRD / DTR / PAS), in simplified form. Still open: PAS/X12 conformance, real CRD trust, DTR pre-population, deadline tracking, public metrics reporting.
- **Phase 5 (AWS deployment):** Terraform for ECS Fargate, RDS Postgres, API Gateway and Cognito, plus `manage.py` to deploy, stop and remove it. Still open: custom domain, WAF, Multi-AZ and backups, S3 links for large exports, a remote Terraform state.
