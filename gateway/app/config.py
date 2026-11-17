"""Gateway settings, read from environment variables (see docker-compose.yml)."""
import json
import os

DEFAULT_CLIENTS = {
    "member-app": {
        "name": "Demo member app",
        "redirect_uris": ["http://localhost:8501/callback"],
    }
}

# Phase 2: backend (system-to-system) clients for the Provider Access API.
# Each one authenticates with a signed JWT (private_key_jwt), so we store only
# its PUBLIC keys: either inline under "jwks" or in a JWKS file at "jwks_path".
#   role:   "provider" (bulk export of attributed members, the default) or
#           "payer" (Phase 3: $member-match and consent-gated member data)
#   scopes: the most this client may ever be granted
#   groups: (provider) ids of the attribution Group(s) it may export
#   organization: the client's organisation identifier. For a payer, how member
#           consents name it as recipient; for a provider, who a prior
#           authorization request is recorded as coming from.
NPI = "http://hl7.org/fhir/sid/us-npi"
DEFAULT_BACKEND_CLIENTS = {
    "provider-demo": {
        "name": "Demo provider group practice",
        "role": "provider",
        "jwks_path": "/data/provider/provider-demo.jwks.json",
        # system/Claim.c is needed to submit a prior authorization request (Phase 4).
        "scopes": ["system/*.read", "system/Claim.c"],
        "groups": ["attributed-provider-demo"],
        # Stamped on every prior authorization this provider submits.
        "organization": {"system": NPI, "value": "1777777776"},
    },
    "payer-demo": {
        "name": "Demo new health plan",
        "role": "payer",
        "jwks_path": "/data/payer/payer-demo.jwks.json",
        "scopes": ["system/*.read"],
        "organization": {"system": NPI, "value": "1999999984"},
    },
}
# Who WE are in a consent: the payer the member is leaving (made-up NPI).
DEFAULT_ORGANIZATION = {"system": NPI, "value": "1888888885"}


class Settings:
    def __init__(self, **overrides):
        env = {
            "public_base_url": os.getenv("PUBLIC_BASE_URL", "http://localhost:8000"),
            "hapi_base_url": os.getenv("HAPI_BASE_URL", "http://localhost:8080/fhir"),
            "key_path": os.getenv("SIGNING_KEY_PATH", "keys/signing-key.pem"),
            "audit_path": os.getenv("AUDIT_LOG_PATH", "logs/audit.jsonl"),
            "demo_password": os.getenv("DEMO_PASSWORD", "demo"),
            "admin_key": os.getenv("ADMIN_KEY", "change-me"),
            "access_token_ttl": int(os.getenv("ACCESS_TOKEN_TTL", "3600")),
            "clients": json.loads(os.getenv("SMART_CLIENTS", "null")) or DEFAULT_CLIENTS,
            "backend_clients": json.loads(os.getenv("BACKEND_CLIENTS", "null")) or DEFAULT_BACKEND_CLIENTS,
            "organization": json.loads(os.getenv("PAYER_ORGANIZATION", "null")) or DEFAULT_ORGANIZATION,
            # System tokens are short-lived on purpose: there is no refresh token,
            # the client just signs a new assertion.
            "system_token_ttl": int(os.getenv("SYSTEM_TOKEN_TTL", "300")),
            # Phase 5: the signing key can come from a secret (AWS) instead of a file.
            "signing_key_pem": os.getenv("SIGNING_KEY_PEM", ""),
            # How members sign in:
            #   demo    - pick a Synthea member and type DEMO_PASSWORD (local only)
            #   cognito - a real identity provider (Amazon Cognito); the demo password is switched off
            "login_mode": os.getenv("LOGIN_MODE", "demo"),
            "cognito_domain": os.getenv("COGNITO_DOMAIN", ""),        # https://<prefix>.auth.<region>.amazoncognito.com
            "cognito_issuer": os.getenv("COGNITO_ISSUER", ""),        # https://cognito-idp.<region>.amazonaws.com/<pool id>
            "cognito_client_id": os.getenv("COGNITO_CLIENT_ID", ""),
            "cognito_client_secret": os.getenv("COGNITO_CLIENT_SECRET", ""),
        }
        env.update(overrides)
        self.public_base_url = env["public_base_url"].rstrip("/")
        self.hapi_base_url = env["hapi_base_url"].rstrip("/")
        self.key_path = env["key_path"]
        self.audit_path = env["audit_path"]
        self.demo_password = env["demo_password"]
        self.admin_key = env["admin_key"]
        self.access_token_ttl = env["access_token_ttl"]
        self.clients = env["clients"]
        self.backend_clients = env["backend_clients"]
        self.organization = env["organization"]
        self.system_token_ttl = env["system_token_ttl"]
        self.signing_key_pem = env["signing_key_pem"]
        self.login_mode = env["login_mode"]
        self.cognito_domain = env["cognito_domain"].rstrip("/")
        self.cognito_issuer = env["cognito_issuer"].rstrip("/")
        self.cognito_client_id = env["cognito_client_id"]
        self.cognito_client_secret = env["cognito_client_secret"]

        # Fail closed: refuse to start half-configured rather than fall back to the demo login.
        if self.login_mode not in ("demo", "cognito"):
            raise ValueError(f"LOGIN_MODE must be 'demo' or 'cognito', not {self.login_mode!r}")
        if self.login_mode == "cognito" and not all((self.cognito_domain, self.cognito_issuer,
                                                     self.cognito_client_id, self.cognito_client_secret)):
            raise ValueError("LOGIN_MODE=cognito needs COGNITO_DOMAIN, COGNITO_ISSUER, "
                             "COGNITO_CLIENT_ID and COGNITO_CLIENT_SECRET")

    @property
    def fhir_base(self) -> str:
        """Public FHIR base URL; also the required `aud` value."""
        return self.public_base_url + "/fhir"

    @property
    def issuer(self) -> str:
        return self.public_base_url + "/auth"
