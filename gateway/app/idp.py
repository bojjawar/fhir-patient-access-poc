"""Member sign-in through a real identity provider: Amazon Cognito (Phase 5).

Locally the member "signs in" by picking a Synthea member and typing the demo
password. Deployed, that is switched off (LOGIN_MODE=cognito) and the gateway
hands sign-in to Cognito, then carries on with the same SMART flow:

  app -> GET /auth/authorize            SMART request validated (auth.py), then
         -> Cognito hosted sign-in      the member signs in there; we never see the password
  Cognito -> GET /auth/cognito/callback we swap Cognito's code for an id_token, verify it,
                                        and find the FHIR Patient this account is linked to
         -> consent screen              "this app wants: ..." Approve / Deny
  member -> POST /auth/consent          approve -> SMART authorization code back to the app

So the gateway is a client of Cognito (OpenID Connect) and, at the same time,
the SMART authorization server for the member app.

Which Patient an account belongs to comes from the Cognito attribute
`custom:fhir_patient`. Only an administrator can set it (see deploy/aws), so a
member can't point their own account at someone else's record.
"""
import base64
import hashlib
import html
import secrets
import time
from urllib.parse import urlencode

import jwt
from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from .auth import PageError, RedirectError, _issue_code, _page, _with_query, validate_authorize
from .policy import _ID_RE

router = APIRouter()
LOGIN_TTL = 600                       # a sign-in or consent screen is valid for 10 minutes
COOKIE = "smart_login"                # ties the sign-in to the browser that started it
SMART_PARAMS = ("response_type", "client_id", "redirect_uri", "scope", "state", "aud",
                "code_challenge", "code_challenge_method")
PATIENT_ATTRIBUTE = "custom:fhir_patient"


class LoginError(Exception):
    """Sign-in could not be completed. The message goes to the audit log, not the browser."""


def _callback_url(settings) -> str:
    return f"{settings.issuer}/cognito/callback"


def _purge(store: dict):
    now = time.time()
    for key in [k for k, v in store.items() if v["exp"] < now]:
        del store[key]


def _fail_page(request: Request, reason: str, client_id: str | None = None):
    request.app.state.audit.record(event="login_failed", client_id=client_id, login="cognito", reason=reason)
    return _page("Sign-in failed", '<div class="card"><h2>Sign-in failed</h2>'
                                   '<p class="err">We could not sign you in. Please start again from the app.</p></div>',
                 status=400)


# ---------------------------------------------------------------- 1. off to Cognito

def start_login(request: Request, params: dict) -> RedirectResponse:
    """Remember the (already validated) SMART request and send the browser to Cognito."""
    s, store = request.app.state.settings, request.app.state.store
    _purge(store.logins)
    state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    binding = secrets.token_urlsafe(32)
    store.logins[state] = {
        "params": {k: params[k] for k in SMART_PARAMS if k in params},
        "nonce": nonce, "verifier": verifier, "binding": binding, "exp": time.time() + LOGIN_TTL}

    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    url = f"{s.cognito_domain}/oauth2/authorize?" + urlencode({
        "response_type": "code", "client_id": s.cognito_client_id, "redirect_uri": _callback_url(s),
        "scope": "openid", "state": state, "nonce": nonce,
        # We use PKCE towards Cognito too, as well as the client secret.
        "code_challenge": challenge, "code_challenge_method": "S256"})
    response = RedirectResponse(url, status_code=302)
    response.set_cookie(COOKIE, binding, max_age=LOGIN_TTL, path="/auth", httponly=True, samesite="lax",
                        secure=s.issuer.startswith("https://"))
    return response


# ---------------------------------------------------------------- 2. back from Cognito

async def _signing_key(request: Request, kid: str):
    """Cognito's public key with this kid, fetched from its JWKS (cached; refetched once if unknown)."""
    keys = request.app.state.idp_keys
    if kid not in keys:
        s = request.app.state.settings
        try:
            r = await request.app.state.http.get(f"{s.cognito_issuer}/.well-known/jwks.json")
            for jwk in (r.json().get("keys") or []) if r.status_code == 200 else []:
                if jwk.get("kid"):
                    keys[jwk["kid"]] = jwk
        except Exception:
            raise LoginError("could not fetch the identity provider's keys")
    return keys.get(kid)


async def verify_id_token(request: Request, id_token: str, nonce: str) -> dict:
    """Check an id_token from Cognito: signature, issuer, audience, expiry, type and nonce."""
    s = request.app.state.settings
    try:
        kid = jwt.get_unverified_header(id_token).get("kid")
    except jwt.PyJWTError:
        raise LoginError("id_token is not a JWT")
    jwk = await _signing_key(request, kid) if kid else None
    if not jwk:
        raise LoginError("id_token is signed with an unknown key")
    try:
        claims = jwt.decode(id_token, jwt.PyJWK.from_dict(jwk).key, algorithms=["RS256"],
                            audience=s.cognito_client_id, issuer=s.cognito_issuer,
                            options={"require": ["iss", "aud", "sub", "exp", "iat"]})
    except (jwt.PyJWTError, ValueError, TypeError) as e:
        raise LoginError(f"invalid id_token: {type(e).__name__}")
    if claims.get("token_use") != "id":
        raise LoginError("token is not an id_token")
    # The nonce we sent must come back: stops an id_token from another sign-in being replayed.
    if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise LoginError("id_token nonce does not match this sign-in")
    return claims


@router.get("/auth/cognito/callback")
async def cognito_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    s, store, http = request.app.state.settings, request.app.state.store, request.app.state.http
    if s.login_mode != "cognito":
        return _page("Not found", '<p class="err">Not found.</p>', status=404)

    # The sign-in must be one we started, still fresh, used once, and in the same browser.
    _purge(store.logins)
    pending = store.logins.pop(state, None) if state else None
    if not pending:
        return _fail_page(request, "unknown, expired or reused sign-in state")
    client_id = pending["params"].get("client_id")
    if not secrets.compare_digest(request.cookies.get(COOKIE, ""), pending["binding"]):
        return _fail_page(request, "sign-in was finished in a different browser", client_id)
    try:
        client, granted = validate_authorize(pending["params"], s)
    except (PageError, RedirectError):
        return _fail_page(request, "SMART request is no longer valid", client_id)

    params = pending["params"]
    if error:
        # The member cancelled at Cognito, or Cognito refused: tell the app, as SMART expects.
        request.app.state.audit.record(event="login_failed", client_id=client_id, login="cognito",
                                       reason=f"identity provider returned {error[:40]}")
        return RedirectResponse(_with_query(params["redirect_uri"], {
            "error": "access_denied", "error_description": "Sign-in was not completed",
            "state": params.get("state", "")}), status_code=302)

    try:
        # Swap Cognito's code for tokens. We authenticate as a confidential client.
        try:
            r = await http.post(f"{s.cognito_domain}/oauth2/token", auth=(s.cognito_client_id, s.cognito_client_secret),
                                data={"grant_type": "authorization_code", "client_id": s.cognito_client_id,
                                      "code": code, "redirect_uri": _callback_url(s),
                                      "code_verifier": pending["verifier"]},
                                headers={"Accept": "application/json"})
        except Exception:
            raise LoginError("identity provider is not reachable")
        if r.status_code != 200 or not r.json().get("id_token"):
            raise LoginError(f"code exchange failed ({r.status_code})")
        claims = await verify_id_token(request, r.json()["id_token"], pending["nonce"])

        # Which member is this? Only the admin-set attribute counts, and the record must exist.
        patient_id = str(claims.get(PATIENT_ATTRIBUTE, ""))
        if not _ID_RE.match(patient_id):
            raise LoginError("account is not linked to a member")
        try:
            pr = await http.get(f"{s.hapi_base_url}/Patient/{patient_id}", headers={"Accept": "application/fhir+json"})
        except Exception:
            raise LoginError("FHIR server is not reachable")
        patient = pr.json() if pr.status_code == 200 else {}
        if patient.get("resourceType") != "Patient" or patient.get("id") != patient_id:
            raise LoginError("account is linked to a member record that does not exist")
    except LoginError as e:
        return _fail_page(request, str(e), client_id)

    request.app.state.audit.record(event="login_success", client_id=client_id, login="cognito",
                                   patient=patient_id, idp_subject=claims["sub"])

    # Signed in. Now the member decides what the app may see.
    _purge(store.consents)
    consent_id = secrets.token_urlsafe(32)
    store.consents[consent_id] = {"params": params, "patient": patient_id, "binding": pending["binding"],
                                  "exp": time.time() + LOGIN_TTL}
    name = (patient.get("name") or [{}])[0]
    who = (" ".join(name.get("given") or []) + " " + (name.get("family") or "")).strip() or "member"
    scopes = "".join(f"<li><code>{html.escape(sc)}</code></li>" for sc in granted)
    return _page("Allow access", f"""
<div class="card"><h2>Demo Health Plan</h2>
<p>Signed in as <b>{html.escape(who)}</b>.</p>
<p><b>{html.escape(client.get('name', client_id or ''))}</b> wants access to your health plan data.</p>
<p>The app will be allowed to:</p><ul>{scopes}</ul>
<form method="post" action="/auth/consent">
<input type="hidden" name="consent_id" value="{html.escape(consent_id)}">
<button name="decision" value="approve">Approve</button>
<button class="secondary" name="decision" value="deny">Deny</button></form></div>""")


# ---------------------------------------------------------------- 3. the member's decision

@router.post("/auth/consent")
async def consent(request: Request):
    s, store = request.app.state.settings, request.app.state.store
    if s.login_mode != "cognito":
        return _page("Not found", '<p class="err">Not found.</p>', status=404)
    form = dict(await request.form())
    _purge(store.consents)
    pending = store.consents.pop(str(form.get("consent_id", "")), None)      # single use
    if not pending:
        return _fail_page(request, "unknown, expired or reused consent screen")
    params = pending["params"]
    if not secrets.compare_digest(request.cookies.get(COOKIE, ""), pending["binding"]):
        return _fail_page(request, "consent was sent from a different browser", params.get("client_id"))
    try:
        _, granted = validate_authorize(params, s)
    except (PageError, RedirectError):
        return _fail_page(request, "SMART request is no longer valid", params.get("client_id"))

    if form.get("decision") != "approve":
        response = RedirectResponse(_with_query(params["redirect_uri"], {
            "error": "access_denied", "error_description": "Member denied access",
            "state": params.get("state", "")}), status_code=302)
    else:
        response = _issue_code(request, params, pending["patient"], granted, login="cognito")
    response.delete_cookie(COOKIE, path="/auth")
    return response
