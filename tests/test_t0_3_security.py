"""T0.3 security hardening tests: restricted CORS origins and debug off by default."""

from __future__ import annotations

from backend.app import create_app, get_cors_origins, is_debug_enabled


def test_t0_3_cors_no_wildcard_by_default(monkeypatch):
    monkeypatch.delenv("ARGUS_CORS_ORIGINS", raising=False)
    origins = get_cors_origins()
    assert "http://localhost:5173" in origins
    assert "http://localhost:5174" in origins
    assert "*" not in origins
    assert "*" not in origins

    app = create_app()
    client = app.test_client()
    resp = client.get("/api/health", headers={"Origin": "https://evil.example.com"})
    assert resp.status_code == 200
    assert resp.headers.get("Access-Control-Allow-Origin") != "*"

    allowed_resp = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    assert allowed_resp.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"


def test_t0_3_debug_off_by_default(monkeypatch):
    monkeypatch.delenv("ARGUS_DEBUG", raising=False)
    assert is_debug_enabled() is False
    app = create_app()
    assert app.debug is False
