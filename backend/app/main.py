"""FastAPI adapter: thin glue around app.service.Service + static PWA hosting.

Run (local testing):  cd backend && DEV_MODE=1 uvicorn app.main:app --port 8000
Run (VPS):            set API_TOKEN / AGENT_TOKEN, put Caddy/nginx (HTTPS) in front.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .service import SECURITY_HEADERS, Service, Settings

settings = Settings.from_env()
svc = Service(settings)
PWA_DIR = Path(os.environ.get("PWA_DIR", Path(__file__).resolve().parents[2] / "pwa"))

app = FastAPI(
    title="Mobile Security Companion",
    docs_url="/api/docs" if settings.dev_mode else None,   # no public API docs in production
    redoc_url=None,
    openapi_url="/api/openapi.json" if settings.dev_mode else None,
)


class ScanIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=4000)


class AlertIn(BaseModel):
    source: str = Field(..., min_length=1, max_length=40)
    severity: str = "info"
    title: str = Field(..., min_length=1, max_length=120)
    detail: str = Field("", max_length=500)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        resp.headers[k] = v
    if request.url.path in ("/", "/sw.js", "/index.html", "/manifest.json"):
        resp.headers["Cache-Control"] = "no-cache"   # always revalidate the shell -> instant updates
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def _ip(request: Request) -> str:
    direct = request.client.host if request.client else "unknown"
    return svc.client_ip(direct, request.headers.get("x-forwarded-for"))


def _out(result) -> JSONResponse:
    status, body = result
    return JSONResponse(body, status_code=status)


# NOTE: plain `def` (not async) -> FastAPI runs these in a worker thread, so the blocking
# network calls inside the scanner never stall the event loop.
@app.get("/api/health")
def health():
    return {"ok": True}


@app.post("/api/scan")
def scan(payload: ScanIn, request: Request, x_api_token: Optional[str] = Header(None)):
    return _out(svc.scan(payload.text, x_api_token, _ip(request)))


@app.get("/api/overview")
def overview(x_api_token: Optional[str] = Header(None)):
    return _out(svc.overview(x_api_token))


@app.get("/api/alerts")
def list_alerts(limit: int = 50, x_api_token: Optional[str] = Header(None)):
    return _out(svc.alerts_list(x_api_token, limit))


@app.post("/api/alerts")
def post_alert(payload: AlertIn, x_agent_token: Optional[str] = Header(None)):
    return _out(svc.alert_post(payload.model_dump(), x_agent_token))


@app.get("/api/whoami")
def whoami(request: Request, x_api_token: Optional[str] = Header(None)):
    return _out(svc.whoami(x_api_token, _ip(request)))


@app.post("/telegram/webhook")
def telegram_webhook(update: dict, x_telegram_bot_api_secret_token: Optional[str] = Header(None)):
    return _out(svc.telegram_update(update, x_telegram_bot_api_secret_token))


# Must be last: serves the PWA (index.html, sw.js, manifest.json, icons, js/*) from "/".
app.mount("/", StaticFiles(directory=str(PWA_DIR), html=True), name="pwa")
