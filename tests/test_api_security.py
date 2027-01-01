"""API error responses must not leak exception text, paths or secrets."""
from __future__ import annotations

from fastapi.testclient import TestClient

from packagesentinel import api


def _client(monkeypatch):
    def boom(payload):
        raise RuntimeError("secret failure at /home/user/private/evidence.sqlite3 token=abc123")
    monkeypatch.setattr(api.engine, "analyze", boom)
    return TestClient(api.app, raise_server_exceptions=False)


def test_502_detail_has_no_exception_text_or_path(monkeypatch):
    client = _client(monkeypatch)
    response = client.post("/api/v1/analyze",
                           json={"ecosystem": "pypi", "package": "demo", "version": "1.0.0"})
    assert response.status_code == 502
    body = response.text
    assert "secret failure" not in body
    assert "/home/user" not in body
    assert "abc123" not in body
    assert "RuntimeError" not in body
    detail = response.json()["detail"]
    assert detail["message"] == "Analysis failed"
    assert detail["correlation_id"]
    assert response.headers.get("X-Correlation-ID") == detail["correlation_id"]


def test_correlation_id_echoed_when_valid(monkeypatch):
    client = _client(monkeypatch)
    response = client.get("/health", headers={"X-Correlation-ID": "req-123_abc"})
    assert response.status_code == 200
    assert response.headers.get("X-Correlation-ID") == "req-123_abc"


def test_correlation_id_replaced_when_invalid(monkeypatch):
    client = _client(monkeypatch)
    response = client.get("/health", headers={"X-Correlation-ID": "bad id with spaces/../"})
    assert response.status_code == 200
    echoed = response.headers.get("X-Correlation-ID", "")
    assert echoed and " " not in echoed and "/" not in echoed
