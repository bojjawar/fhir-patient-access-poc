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
#   scopes: the most this client may ever be granted
#   groups: ids of the attribution Group(s) this provider may export
DEFAULT_BACKEND_CLIENTS = {
    "provider-demo": {
        "name": "Demo provider group practice",
        "jwks_path": "/data/provider/provider-demo.jwks.json",
        "scopes": ["system/*.read"],
        "groups": ["attributed-provider-demo"],
    }
}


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
            # System tokens are short-lived on purpose: there is no refresh token,
            # the client just signs a new assertion.
            "system_token_ttl": int(os.getenv("SYSTEM_TOKEN_TTL", "300")),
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
        self.system_token_ttl = env["system_token_ttl"]

    @property
    def fhir_base(self) -> str:
        """Public FHIR base URL; also the required `aud` value."""
        return self.public_base_url + "/fhir"

    @property
    def issuer(self) -> str:
        return self.public_base_url + "/auth"
