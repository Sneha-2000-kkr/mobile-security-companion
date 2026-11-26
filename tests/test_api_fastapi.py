"""Tests the thin FastAPI adapter (app/main.py). Needs: pip install -r requirements-dev.txt

Skipped automatically when fastapi/httpx are not installed. The logic behind every route is already
covered framework-free in test_service.py; this file only proves the wiring (routes, headers, static files).
"""
import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

EXAMPLE = "https://www.google.com/url?q=http://paypa1-login.com&source=gmail&ust=1795156542138000&sa=E"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    for k, v in {"API_TOKEN": "tok", "AGENT_TOKEN": "agent", "ALERTS_DB": str(tmp_path / "a.db"),
                 "SCAN_ONLINE": "0", "DEV_MODE": "0", "TELEGRAM_BOT_TOKEN": ""}.items():
        monkeypatch.setenv(k, v)
    import app.main as main
    main = importlib.reload(main)
    return TestClient(main.app)


def test_scan_requires_token_and_returns_verdict(client):
    assert client.post("/api/scan", json={"text": EXAMPLE}).status_code == 401
    r = client.post("/api/scan", json={"text": EXAMPLE}, headers={"X-API-Token": "tok"})
    assert r.status_code == 200 and r.json()["verdict"] == "High-Risk Phishing"
    assert r.headers["cache-control"] == "no-store"


def test_scan_validation_is_422(client):
    assert client.post("/api/scan", json={"text": ""}, headers={"X-API-Token": "tok"}).status_code == 422


def test_alert_flow(client):
    body = {"source": "vps", "severity": "high", "title": "SSH brute force"}
    assert client.post("/api/alerts", json=body).status_code == 401
    assert client.post("/api/alerts", json=body, headers={"X-Agent-Token": "agent"}).status_code == 201
    r = client.get("/api/alerts", headers={"X-API-Token": "tok"})
    assert r.status_code == 200 and r.json()["alerts"][0]["title"] == "SSH brute force"


def test_security_headers_and_static_pwa(client):
    r = client.get("/")
    assert r.status_code == 200 and "Aegis" in r.text
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert client.get("/sw.js").headers["cache-control"] == "no-cache"
    assert client.get("/manifest.json").json()["display"] == "standalone"


def test_api_docs_are_off_in_production(client):
    assert client.get("/api/docs").status_code == 404
