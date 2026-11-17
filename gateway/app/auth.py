"""A minimal SMART on FHIR authorization server for the POC.

Supports the standalone-launch flow a member app uses for the Patient Access API:
  authorization code + PKCE (S256), patient context, refresh tokens, OpenID id_token.

The member "login" is a mock identity provider: pick a Synthea member and enter
the demo password. In production this is your real member IdP (Okta, Cognito, ...).
"""
import base64
import hashlib
import html
import json
import os
import secrets
import time
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from jwt.algorithms import RSAAlgorithm

from .policy import is_supported_scope, is_supported_system_scope, system_scope_covered

router = APIRouter()
CODE_TTL = 60

# SMART Backend Services (Phase 2): how a backend client proves who it is.
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ASSERTION_ALGS = ["RS384", "ES384"]     # the two algorithms SMART requires
ASSERTION_MAX_LIFETIME = 300            # an assertion may live 5 minutes at most


# ---------------------------------------------------------------- keys + tokens

class Signer:
    def __init__(self, key_path: str, pem: str = ""):
        if pem:
            # Deployed (Phase 5): the key is injected from a secret, so every
            # container and every restart signs with the same key.
            self.private_key = serialization.load_pem_private_key(pem.encode(), password=None)
        elif os.path.exists(key_path):
            with open(key_path, "rb") as f:
                self.private_key = serialization.load_pem_private_key(f.read(), password=None)
        else:
            self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            os.makedirs(os.path.dirname(key_path) or ".", exist_ok=True)
            with open(key_path, "wb") as f:
                f.write(self.private_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()))
        self.public_key = self.private_key.public_key()
        jwk = json.loads(RSAAlgorithm.to_jwk(self.public_key))
        self.kid = hashlib.sha256(jwk["n"].encode()).hexdigest()[:16]
        self.jwk = {**jwk, "kid": self.kid, "use": "sig", "alg": "RS256"}

    def sign(self, claims: dict) -> str:
        return jwt.encode(claims, self.private_key, algorithm="RS256", headers={"kid": self.kid})

    def verify(self, token: str, audience: str, issuer: str) -> dict:
        return jwt.decode(token, self.public_key, algorithms=["RS256"], audience=audience, issuer=issuer)


class TokenStore:
    """In-memory codes and refresh tokens. A real server persists these."""
    def __init__(self):
        self.codes = {}
        self.refresh = {}
        self.seen_jti = {}      # (client_id, jti) -> expiry; stops assertion replay
        self.logins = {}        # Cognito sign-ins in progress: state -> SMART request (idp.py)
        self.consents = {}      # signed-in members at the consent screen: consent id -> details


def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


# ---------------------------------------------------------------- validation

class PageError(Exception):
    """Can't safely redirect back to the client: show an error page."""


class RedirectError(Exception):
    def __init__(self, redirect_uri, error, description, state):
        self.url = _with_query(redirect_uri, {"error": error, "error_description": description, "state": state})


def _with_query(uri: str, params: dict) -> str:
    params = {k: v for k, v in params.items() if v}
    return uri + ("&" if "?" in uri else "?") + urlencode(params)


def validate_authorize(params: dict, settings):
    client = settings.clients.get(params.get("client_id", ""))
    redirect_uri = params.get("redirect_uri", "")
    if not client or redirect_uri not in client["redirect_uris"]:
        raise PageError("Unknown client_id or unregistered redirect_uri.")
    state = params.get("state", "")
    if params.get("response_type") != "code":
        raise RedirectError(redirect_uri, "unsupported_response_type", "Only response_type=code", state)
    if params.get("code_challenge_method") != "S256" or not params.get("code_challenge"):
        raise RedirectError(redirect_uri, "invalid_request", "PKCE with S256 is required", state)
    if params.get("aud", "").rstrip("/") != settings.fhir_base:
        raise RedirectError(redirect_uri, "invalid_request", "aud must be the FHIR base URL", state)
    granted = [s for s in params.get("scope", "").split() if is_supported_scope(s)]
    if not any(s.startswith("patient/") for s in granted):
        raise RedirectError(redirect_uri, "invalid_scope", "Request at least one patient/ scope", state)
    return client, granted


async def list_members(request: Request):
    settings = request.app.state.settings
    r = await request.app.state.http.get(
        f"{settings.hapi_base_url}/Patient",
        params={"_count": "100", "_elements": "name,birthDate"},
        headers={"Accept": "application/fhir+json"})
    r.raise_for_status()
    members = []
    for e in r.json().get("entry") or []:
        res = e.get("resource") or {}
        name = (res.get("name") or [{}])[0]
        display = " ".join(name.get("given") or []) + " " + (name.get("family") or "")
        members.append((res.get("id"), f"{display.strip() or 'Unnamed'} (born {res.get('birthDate', '?')})"))
    return members


# ---------------------------------------------------------------- pages

_STYLE = """<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:40px auto;padding:0 16px;color:#222}
.card{border:1px solid #ddd;border-radius:12px;padding:20px 24px}select,input{width:100%;padding:8px;margin:6px 0 14px;font-size:15px}
button{padding:10px 18px;font-size:15px;border-radius:8px;border:1px solid #534AB7;background:#534AB7;color:#fff;cursor:pointer}
button.secondary{background:#fff;color:#534AB7}code{background:#f3f3f3;padding:1px 4px;border-radius:4px}.err{color:#a32d2d}</style>"""


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(f"<!doctype html><html><head><title>{html.escape(title)}</title>{_STYLE}</head><body>{body}</body></html>",
                        status_code=status)


def _issue_code(request: Request, params: dict, member: str, granted: list, login: str) -> RedirectResponse:
    """The member has signed in and approved: send the app back an authorization code.

    Shared by both sign-in methods (demo password and Cognito), so everything
    after sign-in is identical however the member proved who they are.
    """
    code = secrets.token_urlsafe(32)
    request.app.state.store.codes[code] = {
        "client_id": params["client_id"], "redirect_uri": params["redirect_uri"], "patient": member,
        "scope": " ".join(granted), "code_challenge": params["code_challenge"],
        "exp": time.time() + CODE_TTL}
    request.app.state.audit.record(event="authorize", client_id=params["client_id"], patient=member,
                                   scope=" ".join(granted), login=login)
    return RedirectResponse(_with_query(params["redirect_uri"], {"code": code, "state": params.get("state", "")}),
                            status_code=302)


def _login_page(params: dict, client: dict, granted: list, members: list, error: str = "") -> HTMLResponse:
    hidden = "".join(
        f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">'
        for k, v in params.items() if k in {
            "response_type", "client_id", "redirect_uri", "scope", "state", "aud",
            "code_challenge", "code_challenge_method"})
    options = "".join(f'<option value="{html.escape(i)}">{html.escape(d)}</option>' for i, d in members)
    scopes = "".join(f"<li><code>{html.escape(s)}</code></li>" for s in granted)
    err = f'<p class="err">{html.escape(error)}</p>' if error else ""
    return _page("Sign in", f"""
<div class="card"><h2>Demo Health Plan: member sign-in</h2>
<p><b>{html.escape(client.get('name', params.get('client_id', '')))}</b> wants access to your health plan data.</p>
{err}<form method="post" action="/auth/authorize">{hidden}
<label>Member (synthetic, from Synthea)</label><select name="member">{options}</select>
<label>Password (demo)</label><input type="password" name="password" autocomplete="off">
<p>The app will be allowed to:</p><ul>{scopes}</ul>
<button name="decision" value="approve">Approve</button>
<button class="secondary" name="decision" value="deny">Deny</button></form></div>""")


# ---------------------------------------------------------------- endpoints

@router.get("/fhir/.well-known/smart-configuration")
async def smart_configuration(request: Request):
    s = request.app.state.settings
    return {
        "issuer": s.issuer,
        "jwks_uri": f"{s.issuer}/jwks",
        "authorization_endpoint": f"{s.issuer}/authorize",
        "token_endpoint": f"{s.issuer}/token",
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
        # "none": the public member app. "private_key_jwt": backend provider systems.
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ASSERTION_ALGS,
        "scopes_supported": sorted(BASE_SCOPES_FOR_DISCOVERY),
        "capabilities": [
            "launch-standalone", "client-public", "context-standalone-patient",
            "permission-patient", "permission-offline", "permission-v1", "permission-v2",
            "sso-openid-connect", "client-confidential-asymmetric"],
    }


BASE_SCOPES_FOR_DISCOVERY = {
    "openid", "fhirUser", "launch/patient", "offline_access", "online_access",
    "patient/*.read", "patient/*.rs", "patient/Patient.read", "patient/ExplanationOfBenefit.read",
    "patient/Coverage.read", "patient/Condition.read", "patient/Observation.read",
    "system/*.read"}


@router.get("/auth/jwks")
async def jwks(request: Request):
    return {"keys": [request.app.state.signer.jwk]}


@router.get("/auth/authorize")
async def authorize_page(request: Request):
    params = dict(request.query_params)
    try:
        client, granted = validate_authorize(params, request.app.state.settings)
    except PageError as e:
        return _page("Error", f'<p class="err">{html.escape(str(e))}</p>')
    except RedirectError as e:
        return RedirectResponse(e.url, status_code=302)
    if request.app.state.settings.login_mode == "cognito":
        # Deployed: the member signs in with the real identity provider (idp.py).
        from .idp import start_login
        return start_login(request, params)
    try:
        members = await list_members(request)
    except Exception:
        return _page("Error", '<p class="err">FHIR server is not reachable yet. Is HAPI up?</p>')
    return _login_page(params, client, granted, members)


@router.post("/auth/authorize")
async def authorize_submit(request: Request):
    form = dict(await request.form())
    settings = request.app.state.settings
    if settings.login_mode != "demo":
        # The demo password form does not exist outside demo mode, whatever is posted to it.
        request.app.state.audit.record(event="login_failed", client_id=form.get("client_id"),
                                       reason="demo password sign-in is disabled")
        return _page("Not found", '<p class="err">Not found.</p>', status=404)
    try:
        client, granted = validate_authorize(form, settings)
    except PageError as e:
        return _page("Error", f'<p class="err">{html.escape(str(e))}</p>')
    except RedirectError as e:
        return RedirectResponse(e.url, status_code=302)

    redirect_uri, state = form["redirect_uri"], form.get("state", "")
    if form.get("decision") != "approve":
        return RedirectResponse(_with_query(redirect_uri, {
            "error": "access_denied", "error_description": "Member denied access", "state": state}), 302)

    members = await list_members(request)
    member = form.get("member", "")
    if form.get("password") != settings.demo_password or member not in {m for m, _ in members}:
        request.app.state.audit.record(event="login_failed", client_id=form["client_id"],
                                       reason="wrong demo password or unknown member")
        return _login_page(form, client, granted, members, error="Sign-in failed. The demo password is set by DEMO_PASSWORD.")
    return _issue_code(request, form, member, granted, login="demo")


def _token_error(error: str, description: str, status: int = 400):
    return JSONResponse({"error": error, "error_description": description}, status_code=status,
                        headers={"Cache-Control": "no-store"})


def _issue_tokens(request: Request, client_id: str, patient: str, scope: str):
    s, signer, now = request.app.state.settings, request.app.state.signer, int(time.time())
    scopes = scope.split()
    fhir_user = f"{s.fhir_base}/Patient/{patient}"
    access = signer.sign({
        "iss": s.issuer, "aud": s.fhir_base, "sub": f"member-{patient}", "client_id": client_id,
        "patient": patient, "scope": scope, "fhirUser": fhir_user,
        "iat": now, "exp": now + s.access_token_ttl, "jti": secrets.token_hex(8)})
    body = {"access_token": access, "token_type": "Bearer", "expires_in": s.access_token_ttl,
            "scope": scope, "patient": patient}
    if "offline_access" in scopes or "online_access" in scopes:
        rt = secrets.token_urlsafe(32)
        request.app.state.store.refresh[rt] = {"client_id": client_id, "patient": patient, "scope": scope}
        body["refresh_token"] = rt
    if "openid" in scopes:
        body["id_token"] = signer.sign({
            "iss": s.issuer, "aud": client_id, "sub": f"member-{patient}", "fhirUser": fhir_user,
            "iat": now, "exp": now + s.access_token_ttl})
    request.app.state.audit.record(event="token_issued", client_id=client_id, patient=patient, scope=scope)
    return JSONResponse(body, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


# ---------------------------------------------------------------- backend services

class ClientAuthError(Exception):
    """The client assertion could not be trusted. The reason goes to the audit log only."""


def _client_public_keys(client: dict) -> list:
    """The client's registered public keys (JWK dicts): inline, or from its JWKS file.

    The file is read on every token request, so a key registered after the
    gateway started is picked up without a restart.
    """
    jwks = client.get("jwks")
    if jwks is None and client.get("jwks_path") and os.path.exists(client["jwks_path"]):
        with open(client["jwks_path"], encoding="utf-8") as f:
            jwks = json.load(f)
    return (jwks or {}).get("keys") or []


def verify_client_assertion(assertion: str, settings, store: TokenStore, now: float | None = None):
    """Check a private_key_jwt client assertion. Returns (client_id, client) or raises.

    The client signs a short-lived JWT with its private key; we hold only the
    public key. No shared secret ever exists, which is the point of the design.
    """
    now = time.time() if now is None else now
    try:
        header = jwt.get_unverified_header(assertion)
        unverified = jwt.decode(assertion, options={"verify_signature": False})
    except jwt.PyJWTError:
        raise ClientAuthError("assertion is not a JWT")

    # 1. Who claims to be calling? (Unverified so far: only used to find the key.)
    client_id = unverified.get("iss")
    client = settings.backend_clients.get(client_id) if isinstance(client_id, str) else None
    if not client:
        raise ClientAuthError("unknown client")

    # 2. Find that client's registered public key by key id.
    jwk = next((k for k in _client_public_keys(client) if k.get("kid") and k.get("kid") == header.get("kid")), None)
    if not jwk:
        raise ClientAuthError("no registered key with this kid")

    # 3. Verify signature, expiry, issuer and audience. `aud` must be OUR token
    #    endpoint, so an assertion made for another server can't be replayed here.
    try:
        claims = jwt.decode(
            assertion, jwt.PyJWK.from_dict(jwk).key, algorithms=ASSERTION_ALGS,
            audience=f"{settings.issuer}/token", issuer=client_id,
            options={"require": ["iss", "sub", "aud", "exp", "jti"]})
    except (jwt.PyJWTError, ValueError, TypeError) as e:
        raise ClientAuthError(f"invalid assertion: {type(e).__name__}")
    if claims["sub"] != client_id:
        raise ClientAuthError("iss and sub must both be the client_id")
    if claims["exp"] - now > ASSERTION_MAX_LIFETIME:
        raise ClientAuthError("assertion lifetime is longer than 5 minutes")

    # 4. Single use: remember the jti until the assertion expires.
    for key in [k for k, exp in store.seen_jti.items() if exp < now]:
        del store.seen_jti[key]
    if (client_id, claims["jti"]) in store.seen_jti:
        raise ClientAuthError("assertion was already used (jti replay)")
    store.seen_jti[(client_id, claims["jti"])] = claims["exp"]
    return client_id, client


def _client_credentials(request: Request, form: dict):
    """grant_type=client_credentials: issue a system token to a backend provider client."""
    s, audit = request.app.state.settings, request.app.state.audit
    if form.get("client_assertion_type") != ASSERTION_TYPE or not form.get("client_assertion"):
        return _token_error("invalid_client", "A private_key_jwt client assertion is required", 401)
    try:
        client_id, client = verify_client_assertion(form["client_assertion"], s, request.app.state.store)
    except ClientAuthError as e:
        # The caller gets one generic message; the audit log gets the real reason.
        audit.record(event="token_denied", grant="client_credentials", reason=str(e))
        return _token_error("invalid_client", "Client authentication failed", 401)

    # Grant only system scopes that are within what this client was registered for.
    granted = [sc for sc in form.get("scope", "").split()
               if is_supported_system_scope(sc) and system_scope_covered(sc, client.get("scopes") or [])]
    if not granted:
        audit.record(event="token_denied", grant="client_credentials", client_id=client_id, reason="no grantable scope")
        return _token_error("invalid_scope", "Request a system/ scope this client is registered for")

    now, scope = int(time.time()), " ".join(granted)
    # Note what is NOT here: no `patient` claim. That is how the FHIR endpoint
    # tells a system token from a member token, and no refresh token is issued.
    access = request.app.state.signer.sign({
        "iss": s.issuer, "aud": s.fhir_base, "sub": client_id, "client_id": client_id,
        "scope": scope, "iat": now, "exp": now + s.system_token_ttl, "jti": secrets.token_hex(8)})
    audit.record(event="token_issued", grant="client_credentials", client_id=client_id, scope=scope)
    return JSONResponse({"access_token": access, "token_type": "Bearer", "expires_in": s.system_token_ttl, "scope": scope},
                        headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


@router.post("/auth/token")
async def token(request: Request):
    form = dict(await request.form())
    store = request.app.state.store
    grant, client_id = form.get("grant_type"), form.get("client_id", "")
    if grant == "client_credentials":
        # Backend clients identify themselves inside the signed assertion, not with client_id.
        return _client_credentials(request, form)
    if client_id not in request.app.state.settings.clients:
        return _token_error("invalid_client", "Unknown client_id", 401)

    if grant == "authorization_code":
        entry = store.codes.pop(form.get("code", ""), None)   # single use
        if (not entry or entry["exp"] < time.time() or entry["client_id"] != client_id
                or entry["redirect_uri"] != form.get("redirect_uri")):
            return _token_error("invalid_grant", "Code is invalid, expired, or was issued to another client")
        if pkce_challenge(form.get("code_verifier", "")) != entry["code_challenge"]:
            return _token_error("invalid_grant", "PKCE verification failed")
        return _issue_tokens(request, client_id, entry["patient"], entry["scope"])

    if grant == "refresh_token":
        entry = store.refresh.pop(form.get("refresh_token", ""), None)   # rotate on use
        if not entry or entry["client_id"] != client_id:
            return _token_error("invalid_grant", "Refresh token is invalid")
        return _issue_tokens(request, client_id, entry["patient"], entry["scope"])

    return _token_error("unsupported_grant_type", "Use authorization_code, refresh_token or client_credentials")
