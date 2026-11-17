"""SMART on FHIR gateway for a payer Patient Access API (POC)."""
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import auth, fhir_proxy, idp, prior_auth
from .audit import AuditLog
from .bulk import ExportJobs
from .p2p import P2PPages
from .config import Settings


def create_app(settings: Settings | None = None, transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        await app.state.http.aclose()

    app = FastAPI(title="Payer Patient Access API gateway (POC)", lifespan=lifespan)
    app.state.settings = settings
    app.state.signer = auth.Signer(settings.key_path, settings.signing_key_pem)
    app.state.idp_keys = {}      # Cognito's public signing keys, by kid (idp.py)
    app.state.store = auth.TokenStore()
    app.state.audit = AuditLog(settings.audit_path)
    app.state.exports = ExportJobs()
    app.state.p2p_pages = P2PPages()
    app.state.http = httpx.AsyncClient(transport=transport, timeout=60)

    # Browser-based member apps call the FHIR API directly, so allow CORS.
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"],
                       allow_headers=["Authorization", "Content-Type"])

    @app.get("/")
    async def home():
        return {"service": "Patient Access API gateway (POC)",
                "fhir_base": settings.fhir_base,
                "smart_configuration": settings.fhir_base + "/.well-known/smart-configuration"}

    app.include_router(auth.router)
    app.include_router(idp.router)             # /auth/cognito/callback, /auth/consent (Phase 5)
    app.include_router(prior_auth.router)      # /cds-services (CDS Hooks)
    app.include_router(fhir_proxy.router)
    return app
# Run with: uvicorn app.main:create_app --factory
