"""Demo third-party member app: connects to the payer with SMART on FHIR and shows claims.

Server-side app, so tokens never reach the browser. It discovers the payer's
endpoints, runs authorization code + PKCE, then reads ExplanationOfBenefit and
Condition for the signed-in member.
"""
import base64
import hashlib
import html
import os
import secrets
from urllib.parse import urlencode

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse

FHIR_PUBLIC = os.getenv("FHIR_BASE_PUBLIC", "http://localhost:8000/fhir").rstrip("/")
FHIR_INTERNAL = os.getenv("FHIR_BASE_INTERNAL", FHIR_PUBLIC).rstrip("/")
CLIENT_ID = os.getenv("CLIENT_ID", "member-app")
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://localhost:8501/callback")
SCOPES = os.getenv("SCOPES", "launch/patient openid fhirUser offline_access patient/*.read")

PUBLIC_ROOT = FHIR_PUBLIC.removesuffix("/fhir")
INTERNAL_ROOT = FHIR_INTERNAL.removesuffix("/fhir")

app = FastAPI(title="Demo member app")
SESSIONS: dict[str, dict] = {}

STYLE = """<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 16px;color:#222}
table{border-collapse:collapse;width:100%;margin:8px 0 28px}th,td{border-bottom:1px solid #e5e5e5;padding:6px 8px;text-align:left;font-size:14px}
th{background:#f6f6f6}td:first-child,td:nth-last-child(-n+2){white-space:nowrap}a.btn{display:inline-block;padding:10px 18px;border-radius:8px;background:#0F6E56;color:#fff;text-decoration:none}
.muted{color:#666;font-size:13px}code{background:#f3f3f3;padding:1px 4px;border-radius:4px}</style>"""


def page(body: str) -> HTMLResponse:
    return HTMLResponse(f"<!doctype html><html><head><title>Demo member app</title>{STYLE}</head><body>{body}</body></html>")


def internal(url: str) -> str:
    """Server-side calls go over the Docker network, not localhost."""
    return url.replace(PUBLIC_ROOT, INTERNAL_ROOT, 1)


def session(request: Request) -> dict:
    return SESSIONS.get(request.cookies.get("sid", ""), {})


async def discover() -> dict:
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.get(f"{FHIR_INTERNAL}/.well-known/smart-configuration")
        r.raise_for_status()
        return r.json()


@app.get("/")
async def home(request: Request):
    s = session(request)
    if s.get("token"):
        return RedirectResponse("/claims")
    return page(f"""<h2>My Health Wallet <span class="muted">(demo third-party app)</span></h2>
<p>Connect to your health plan to see your claims and conditions, using the payer's Patient Access API.</p>
<a class="btn" href="/login">Connect to my health plan</a>
<p class="muted">FHIR server: <code>{html.escape(FHIR_PUBLIC)}</code></p>""")


@app.get("/login")
async def login():
    cfg = await discover()
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state, sid = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
    SESSIONS[sid] = {"state": state, "verifier": verifier, "token_endpoint": cfg["token_endpoint"]}
    q = urlencode({"response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
                   "scope": SCOPES, "state": state, "aud": FHIR_PUBLIC,
                   "code_challenge": challenge, "code_challenge_method": "S256"})
    resp = RedirectResponse(f"{cfg['authorization_endpoint']}?{q}")
    resp.set_cookie("sid", sid, httponly=True, samesite="lax")
    return resp


@app.get("/callback")
async def callback(request: Request, code: str = "", state: str = "", error: str = "", error_description: str = ""):
    s = session(request)
    if error:
        return page(f"<p>Authorization failed: <b>{html.escape(error)}</b> {html.escape(error_description)}</p><a href='/'>Back</a>")
    if not s or state != s.get("state"):
        return page("<p>State mismatch. Start again.</p><a href='/'>Back</a>")
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(internal(s["token_endpoint"]), data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI,
            "client_id": CLIENT_ID, "code_verifier": s["verifier"]})
    if r.status_code != 200:
        return page(f"<p>Token exchange failed: {html.escape(r.text)}</p>")
    s["token"] = r.json()
    return RedirectResponse("/claims")


async def fhir_get(token: str, path: str, params: dict | None = None) -> dict:
    async with httpx.AsyncClient(timeout=60) as c:
        r = await c.get(f"{FHIR_INTERNAL}/{path}", params=params,
                        headers={"Authorization": f"Bearer {token}", "Accept": "application/fhir+json"})
        r.raise_for_status()
        return r.json()


def _money(eob: dict, category_words: tuple) -> str:
    for t in eob.get("total") or []:
        text = " ".join(c.get("display", "") + " " + c.get("code", "")
                        for c in (t.get("category") or {}).get("coding") or []).lower()
        if any(w in text for w in category_words):
            return f"${t.get('amount', {}).get('value', 0):,.2f}"
    return ""


def _human_name(resource: dict) -> str:
    """'Given Family' from a Patient or Practitioner resource."""
    name = (resource.get("name") or [{}])[0]
    return (" ".join(name.get("given") or []) + " " + (name.get("family") or "")).strip()


def _provider_label(eob: dict, practitioners: dict) -> str:
    """Who provided the service: practitioner name and/or facility.

    Synthea's EOBs carry `provider` as a bare reference (Practitioner/123) with no
    display text, so the name comes from the Practitioner resources that the
    search pulled in with `_include`. The facility name is on the EOB itself.
    """
    provider = eob.get("provider") or {}
    who = provider.get("display") or practitioners.get(provider.get("reference", ""), "")
    where = (eob.get("facility") or {}).get("display", "")
    return " · ".join(part for part in (who, where) if part)


@app.get("/claims")
async def claims(request: Request):
    s = session(request)
    tok = s.get("token")
    if not tok:
        return RedirectResponse("/")
    at, pid = tok["access_token"], tok["patient"]
    patient = await fhir_get(at, f"Patient/{pid}")
    # `_include` asks the server to add each claim's Practitioner to the same Bundle,
    # so provider names need no extra round trips. The gateway allows it because
    # Practitioner is reference data, not another member's record.
    eobs = await fhir_get(at, "ExplanationOfBenefit", {
        "_count": "50", "_sort": "-created", "_include": "ExplanationOfBenefit:provider"})
    conds = await fhir_get(at, "Condition", {"_count": "50"})

    # Prior authorizations (Phase 4): the payer's decisions, with the request each one answers.
    auths = await fhir_get(at, "ClaimResponse", {
        "use": "preauthorization", "_count": "50", "_sort": "-created", "_include": "ClaimResponse:request"})
    auth_entries = [e["resource"] for e in auths.get("entry") or []]
    requests = {f"Claim/{r.get('id')}": r for r in auth_entries if r.get("resourceType") == "Claim"}
    arow = ""
    for r in auth_entries:
        if r.get("resourceType") != "ClaimResponse":
            continue
        request_claim = requests.get((r.get("request") or {}).get("reference", ""), {})
        service = (((request_claim.get("item") or [{}])[0].get("productOrService") or {}).get("coding") or [{}])[0]
        arow += (f"<tr><td>{html.escape((r.get('created') or '')[:10])}</td>"
                 f"<td>{html.escape(service.get('display') or service.get('code', ''))}</td>"
                 f"<td>{html.escape(r.get('disposition', ''))}</td>"
                 f"<td>{html.escape(r.get('preAuthRef', ''))}</td>"
                 f"<td>{html.escape((r.get('preAuthPeriod') or {}).get('end', ''))}</td></tr>")

    who = _human_name(patient)
    entries = [e["resource"] for e in eobs.get("entry") or []]
    practitioners = {f"Practitioner/{r.get('id')}": _human_name(r)
                     for r in entries if r.get("resourceType") == "Practitioner"}
    rows = ""
    for r in entries:
        if r.get("resourceType") != "ExplanationOfBenefit":
            continue   # skip the included Practitioner entries
        ctype = ((r.get("type") or {}).get("coding") or [{}])[0]
        rows += (f"<tr><td>{html.escape((r.get('billablePeriod') or {}).get('start', '')[:10])}</td>"
                 f"<td>{html.escape(ctype.get('display') or ctype.get('code', ''))}</td>"
                 f"<td>{html.escape(_provider_label(r, practitioners))}</td>"
                 f"<td>{_money(r, ('submitted',))}</td>"
                 f"<td>${(r.get('payment') or {}).get('amount', {}).get('value', 0):,.2f}</td></tr>")
    crow = ""
    for e in conds.get("entry") or []:
        r = e["resource"]
        code = ((r.get("code") or {}).get("coding") or [{}])[0]
        status = (((r.get("clinicalStatus") or {}).get("coding") or [{}])[0]).get("code", "")
        crow += (f"<tr><td>{html.escape(code.get('display', ''))}</td>"
                 f"<td>{html.escape((r.get('onsetDateTime') or '')[:10])}</td><td>{html.escape(status)}</td></tr>")
    return page(f"""<h2>Hello, {html.escape(who.strip())}</h2>
<p class="muted">Member ID (FHIR Patient): <code>{html.escape(pid)}</code> · Scopes granted: <code>{html.escape(tok.get('scope', ''))}</code>
· <a href="/logout">Disconnect</a></p>
<h3>Prior authorizations</h3>
<table><tr><th>Requested</th><th>Service</th><th>Decision</th><th>Reference</th><th>Valid to</th></tr>{arow or '<tr><td colspan=5>None</td></tr>'}</table>
<h3>Claims (ExplanationOfBenefit), most recent 50</h3>
<table><tr><th>Service date</th><th>Claim type</th><th>Provider</th><th>Billed</th><th>Plan paid</th></tr>{rows or '<tr><td colspan=5>None</td></tr>'}</table>
<h3>Conditions</h3>
<table><tr><th>Condition</th><th>Onset</th><th>Status</th></tr>{crow or '<tr><td colspan=3>None</td></tr>'}</table>""")


@app.get("/logout")
async def logout(request: Request):
    SESSIONS.pop(request.cookies.get("sid", ""), None)
    resp = RedirectResponse("/")
    resp.delete_cookie("sid")
    return resp
