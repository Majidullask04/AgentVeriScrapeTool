"""MCP production-readiness tests (Phase 6 / Section 7.2)."""
import json
import logging
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main


_MCP_INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "pytest-mcp-client", "version": "1.0.0"},
    },
}

_MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


@pytest.fixture(autouse=True)
def _clean_env_and_limiter(monkeypatch):
    monkeypatch.delenv("VERISCRAPE_MCP_TOKENS", raising=False)
    monkeypatch.delenv("VERISCRAPE_MCP_TOKEN", raising=False)
    monkeypatch.delenv("VERISCRAPE_API_KEY", raising=False)
    monkeypatch.delenv("VERISCRAPE_RATE_LIMIT_PER_MINUTE", raising=False)
    main.reset_rate_limiter()
    yield
    main.reset_rate_limiter()


def test_mcp_per_client_tokens_and_revocation(monkeypatch):
    monkeypatch.setenv(
        "VERISCRAPE_MCP_TOKENS",
        json.dumps({"client-a": "tok-aaa", "client-b": "tok-bbb"}),
    )
    client = TestClient(main.app)

    res_a = client.post(
        "/mcp",
        headers={**_MCP_HEADERS, "Authorization": "Bearer tok-aaa"},
        json=_MCP_INIT_BODY,
    )
    assert res_a.status_code == 200

    res_b = client.post(
        "/mcp",
        headers={**_MCP_HEADERS, "Authorization": "Bearer tok-bbb"},
        json=_MCP_INIT_BODY,
    )
    assert res_b.status_code == 200

    # Revoke client-a
    monkeypatch.setenv("VERISCRAPE_MCP_TOKENS", json.dumps({"client-b": "tok-bbb"}))
    res_a_revoked = client.post(
        "/mcp",
        headers={**_MCP_HEADERS, "Authorization": "Bearer tok-aaa"},
        json=_MCP_INIT_BODY,
    )
    assert res_a_revoked.status_code == 401

    res_b_still_ok = client.post(
        "/mcp",
        headers={**_MCP_HEADERS, "Authorization": "Bearer tok-bbb"},
        json=_MCP_INIT_BODY,
    )
    assert res_b_still_ok.status_code == 200


def test_mcp_legacy_single_token_fallback(monkeypatch):
    monkeypatch.setenv("VERISCRAPE_MCP_TOKEN", "legacy-tok")
    client = TestClient(main.app)

    ok_res = client.post(
        "/mcp",
        headers={**_MCP_HEADERS, "Authorization": "Bearer legacy-tok"},
        json=_MCP_INIT_BODY,
    )
    assert ok_res.status_code == 200

    bad_res = client.post(
        "/mcp",
        headers={**_MCP_HEADERS, "Authorization": "Bearer wrong-tok"},
        json=_MCP_INIT_BODY,
    )
    assert bad_res.status_code == 401


def test_mcp_options_preflight_not_blocked(monkeypatch):
    monkeypatch.setenv(
        "VERISCRAPE_MCP_TOKENS",
        json.dumps({"client-a": "tok-aaa"}),
    )
    client = TestClient(main.app)

    res = client.options(
        "/mcp",
        headers={
            "Origin": "https://inspector.modelcontextprotocol.io",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Authorization, Content-Type, Mcp-Session-Id",
        },
    )
    assert res.status_code != 401
    assert res.status_code in {200, 204}


def test_mcp_rate_limit_isolated_per_caller(monkeypatch):
    monkeypatch.setenv("VERISCRAPE_RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setenv(
        "VERISCRAPE_MCP_TOKENS",
        json.dumps({"noisy": "tok-1", "healthy": "tok-2"}),
    )
    main.reset_rate_limiter()
    client = TestClient(main.app)

    for _ in range(2):
        r = client.post(
            "/mcp",
            headers={**_MCP_HEADERS, "Authorization": "Bearer tok-1"},
            json=_MCP_INIT_BODY,
        )
        assert r.status_code == 200

    r_limited = client.post(
        "/mcp",
        headers={**_MCP_HEADERS, "Authorization": "Bearer tok-1"},
        json=_MCP_INIT_BODY,
    )
    assert r_limited.status_code == 429

    # Healthy caller must not be starved by noisy caller
    r_healthy = client.post(
        "/mcp",
        headers={**_MCP_HEADERS, "Authorization": "Bearer tok-2"},
        json=_MCP_INIT_BODY,
    )
    assert r_healthy.status_code == 200


def test_api_rate_limit_uses_x_forwarded_for(monkeypatch):
    monkeypatch.setenv("VERISCRAPE_RATE_LIMIT_PER_MINUTE", "1")
    main.reset_rate_limiter()
    client = TestClient(main.app)

    # First call from IP 203.0.113.10 consumes its 1-request budget (422 body validation is fine, rate limit runs before route)
    r1 = client.post(
        "/api/verify",
        headers={"X-Forwarded-For": "203.0.113.10, 10.0.0.1"},
        json={},
    )
    assert r1.status_code != 429

    r2 = client.post(
        "/api/verify",
        headers={"X-Forwarded-For": "203.0.113.10, 10.0.0.1"},
        json={},
    )
    assert r2.status_code == 429

    # Different client IP behind the same Cloud Run proxy must not be rate-limited
    r3 = client.post(
        "/api/verify",
        headers={"X-Forwarded-For": "203.0.113.99, 10.0.0.1"},
        json={},
    )
    assert r3.status_code != 429


def test_well_known_mcp_discovery_manifest():
    client = TestClient(main.app)
    res = client.get("/.well-known/mcp.json")
    assert res.status_code == 200
    body = res.json()
    assert body["endpoint"] == "/mcp"
    assert body["transport"] == "streamable-http"
    assert "safe_browse_and_verify" in body["tools"]


def test_mcp_structured_json_access_log(monkeypatch, caplog):
    monkeypatch.setenv(
        "VERISCRAPE_MCP_TOKENS",
        json.dumps({"client-a": "secret-tok-aaa"}),
    )
    client = TestClient(main.app)

    with caplog.at_level(logging.INFO, logger="veriscrape.mcp.access"):
        res = client.post(
            "/mcp",
            headers={**_MCP_HEADERS, "Authorization": "Bearer secret-tok-aaa"},
            json=_MCP_INIT_BODY,
        )
    assert res.status_code == 200

    mcp_records = [r for r in caplog.records if r.name == "veriscrape.mcp.access"]
    assert mcp_records, "Expected structured log entry from veriscrape.mcp.access"
    raw_msg = mcp_records[-1].getMessage()
    assert "secret-tok-aaa" not in raw_msg
    parsed = json.loads(raw_msg)
    assert parsed["event"] == "mcp_request"
    assert parsed["caller_id"] == "client-a"
    assert parsed["status_code"] == 200
    assert isinstance(parsed["latency_ms"], (int, float))
