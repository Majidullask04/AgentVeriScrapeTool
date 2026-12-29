"""Unit tests for GeminiKeyPool (5-key loading, round-robin, failover, and /health)."""
from __future__ import annotations

import logging
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

import gemini_key_pool
from google_security import GeminiSafetyBlockedError
import main


def _clear_gemini_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "GEMINI_API_KEYS",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        *(f"GEMINI_API_KEY_{i}" for i in range(1, 11)),
    ):
        monkeypatch.delenv(var, raising=False)


def test_pool_loads_dedupes_and_ignores_placeholders(monkeypatch: pytest.MonkeyPatch):
    _clear_gemini_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEYS", " sk-a , sk-b , your_gemini_api_key_here , sk-a ")
    monkeypatch.setenv("GEMINI_API_KEY", "sk-c")
    monkeypatch.setenv("GEMINI_API_KEY_1", "sk-d")
    monkeypatch.setenv("GEMINI_API_KEY_2", "sk-b")
    monkeypatch.setenv("GEMINI_API_KEY_5", "sk-e")

    keys = gemini_key_pool.load_gemini_api_keys()
    assert keys == ["sk-a", "sk-b", "sk-c", "sk-d", "sk-e"]

    pool = gemini_key_pool.GeminiKeyPool()
    assert pool.status() == {
        "keys_configured": 5,
        "keys_healthy": 5,
        "keys_in_cooldown": 0,
        "keys_disabled": 0,
        "standard_keys_healthy": 5,
        "grounding_keys_healthy": 5,
        "last_error_summary": "",
    }


@pytest.mark.asyncio
async def test_pool_round_robin_spreads_traffic_across_5_keys(monkeypatch: pytest.MonkeyPatch):
    _clear_gemini_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEYS", "k1,k2,k3,k4,k5")
    pool = gemini_key_pool.GeminiKeyPool()

    used: list[str] = []

    async def fake_call(client):
        used.append(client._api_client.api_key)
        return "ok"

    for _ in range(5):
        res = await pool.execute_with_failover(fake_call, operation_name="test_rr")
        assert res == "ok"

    assert used == ["k1", "k2", "k3", "k4", "k5"]


@pytest.mark.asyncio
async def test_pool_failover_on_429_503_and_401_without_leaking_keys(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
):
    _clear_gemini_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEYS", "secret-k1,secret-k2,secret-k3,secret-k4")
    monkeypatch.setenv("GEMINI_KEY_COOLDOWN_SECONDS", "60")
    pool = gemini_key_pool.GeminiKeyPool()

    class HttpErr(Exception):
        def __init__(self, code: int, msg: str):
            super().__init__(msg)
            self.code = code

    attempts: list[str] = []

    async def flaky_call(client):
        k = client._api_client.api_key
        attempts.append(k)
        if k == "secret-k1":
            raise HttpErr(429, "429 RESOURCE_EXHAUSTED")
        if k == "secret-k2":
            raise HttpErr(503, "503 UNAVAILABLE")
        if k == "secret-k3":
            raise HttpErr(401, "401 API_KEY_INVALID")
        return "recovered-on-k4"

    with caplog.at_level(logging.WARNING):
        result = await pool.execute_with_failover(flaky_call, operation_name="verify_claims")

    assert result == "recovered-on-k4"
    assert attempts == ["secret-k1", "secret-k2", "secret-k3", "secret-k4"]

    st = pool.status()
    assert st == {
        "keys_configured": 4,
        "keys_healthy": 1,
        "keys_in_cooldown": 2,
        "keys_disabled": 1,
        "standard_keys_healthy": 1,
        "grounding_keys_healthy": 3,
        "last_error_summary": st["last_error_summary"],
    }
    assert "key#3" in str(st["last_error_summary"])
    # Ensure raw API keys never appear in logs or status
    log_text = caplog.text
    assert "key#1 failed (429) [standard] on verify_claims -> failing over to key#2" in log_text
    assert "key#2 failed (503) [standard] on verify_claims -> failing over to key#3" in log_text
    assert "key#3 failed (401) [standard] on verify_claims -> failing over to key#4" in log_text
    for raw_key in ("secret-k1", "secret-k2", "secret-k3", "secret-k4"):
        assert raw_key not in log_text
        assert raw_key not in str(st)


@pytest.mark.asyncio
async def test_pool_safety_block_does_not_failover_or_disable_key(
    monkeypatch: pytest.MonkeyPatch,
):
    _clear_gemini_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEYS", "k1,k2")
    pool = gemini_key_pool.GeminiKeyPool()

    calls = 0

    async def blocked_call(_client):
        nonlocal calls
        calls += 1
        raise GeminiSafetyBlockedError("Safety filter triggered")

    with pytest.raises(GeminiSafetyBlockedError):
        await pool.execute_with_failover(blocked_call, operation_name="safety_test")

    assert calls == 1
    assert pool.status()["keys_healthy"] == 2


@pytest.mark.asyncio
async def test_pool_raises_when_all_keys_exhausted(monkeypatch: pytest.MonkeyPatch):
    _clear_gemini_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEYS", "k1,k2")
    pool = gemini_key_pool.GeminiKeyPool()

    async def always_429(_client):
        raise RuntimeError("429 RESOURCE_EXHAUSTED")

    with pytest.raises(RuntimeError, match="429"):
        await pool.execute_with_failover(always_429, operation_name="exhausted")

    assert pool.status()["keys_in_cooldown"] == 2
    assert pool.status()["keys_healthy"] == 0
    # Next call while all keys are in cooldown uses last_resort (tries shortest cooldown once)
    with pytest.raises(RuntimeError, match="429"):
        await pool.execute_with_failover(always_429, operation_name="exhausted")


def test_health_endpoint_exposes_safe_gemini_pool_status(monkeypatch: pytest.MonkeyPatch):
    _clear_gemini_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEYS", "health-k1,health-k2,health-k3")
    client = TestClient(main.app)
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["gemini_pool"] == {
        "keys_configured": 3,
        "keys_healthy": 3,
        "keys_in_cooldown": 0,
        "keys_disabled": 0,
        "standard_keys_healthy": 3,
        "grounding_keys_healthy": 3,
        "last_error_summary": "",
    }
    assert "health-k1" not in resp.text


def test_verifier_default_concurrency_is_2(monkeypatch: pytest.MonkeyPatch):
    import verifier

    monkeypatch.delenv("VERIFIER_MAX_CONCURRENCY", raising=False)
    assert verifier._verifier_max_concurrency() == 2
    assert verifier.CLAIM_VERIFY_CONCURRENCY == 2
    assert verifier.GROUNDING_TASK_STAGGER_S == 0.15


@pytest.mark.asyncio
async def test_pool_cooldown_expiry_restores_429_but_401_stays_disabled(
    monkeypatch: pytest.MonkeyPatch,
):
    _clear_gemini_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEYS", "k1,k2")
    monkeypatch.setenv("GEMINI_KEY_COOLDOWN_SECONDS", "60")

    fake_now = [1000.0]
    monkeypatch.setattr(gemini_key_pool.time, "monotonic", lambda: fake_now[0])
    pool = gemini_key_pool.GeminiKeyPool()

    class HttpErr(Exception):
        def __init__(self, code: int, msg: str):
            super().__init__(msg)
            self.code = code

    async def fail_both(client):
        k = client._api_client.api_key
        if k == "k1":
            raise HttpErr(429, "429 RESOURCE_EXHAUSTED")
        raise HttpErr(401, "401 API_KEY_INVALID")

    with pytest.raises(HttpErr):
        await pool.execute_with_failover(fail_both, operation_name="expiry_test")

    assert pool.status()["keys_in_cooldown"] == 1
    assert pool.status()["keys_disabled"] == 1
    assert pool.status()["keys_healthy"] == 0

    # Advance past 60s cooldown: k1 is restored, k2 remains permanently disabled
    fake_now[0] += 61.0
    assert pool.status()["keys_in_cooldown"] == 0
    assert pool.status()["keys_disabled"] == 1
    assert pool.status()["keys_healthy"] == 1

    async def ok_call(client):
        return client._api_client.api_key

    assert await pool.execute_with_failover(ok_call, operation_name="expiry_test") == "k1"


@pytest.mark.asyncio
async def test_grounding_cooldown_does_not_block_standard_bucket(
    monkeypatch: pytest.MonkeyPatch,
):
    _clear_gemini_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEYS", "k1,k2")
    pool = gemini_key_pool.GeminiKeyPool()

    async def grounding_429(_client):
        raise RuntimeError("429 RESOURCE_EXHAUSTED")

    with pytest.raises(RuntimeError, match="429"):
        await pool.execute_with_failover(
            grounding_429, operation_name="verify_claims_batched", bucket="grounding"
        )

    st = pool.status()
    assert st["grounding_keys_healthy"] == 0
    assert st["standard_keys_healthy"] == 2

    async def standard_ok(client):
        return client._api_client.api_key

    assert (
        await pool.execute_with_failover(
            standard_ok, operation_name="arena_downstream_agent", bucket="standard"
        )
        in ("k1", "k2")
    )


def test_verifier_grounding_model_defaults_to_gemini_model(monkeypatch: pytest.MonkeyPatch):
    import verifier

    monkeypatch.delenv("GROUNDING_MODEL", raising=False)
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    assert verifier._get_grounding_model() == "gemini-3.5-flash-lite"
    monkeypatch.setenv("GROUNDING_MODEL", "gemini-2.5-flash")
    assert verifier._get_grounding_model() == "gemini-2.5-flash"
