import asyncio
import time
from unittest.mock import AsyncMock

import base58
import httpx
import pytest
from fastapi.testclient import TestClient

import advisory
import guard

A, B, C = [base58.b58encode(bytes([i]) * 32).decode() for i in (0, 1, 2)]
HEAD = {"Authorization": "Bearer " + "k" * 32}


@pytest.fixture
def service(monkeypatch):
    monkeypatch.setenv("GUARD_TOKEN", "k" * 32)
    monkeypatch.setenv("WALLET_ENABLED", "1")
    monkeypatch.setenv("WALLET_GOPLUS", "1")
    with TestClient(guard.app) as client:
        yield client, guard.app.state.wallet


def test_api(service):
    client, w = service
    assert client.get("/wallet/status").status_code == 403
    assert client.post("/wallet/check", json={"event": "login", "addresses": [A]}).status_code == 403
    assert client.get("/wallet/status", headers=HEAD).json()["enabled"]
    w.lookup = AsyncMock(
        side_effect=[{"source": "goplus", "status": "flagged"}, {"source": "goplus", "status": "unknown"}]
    )
    result = client.post(
        "/wallet/check", headers=HEAD, json={"event": "create_deal", "addresses": [A, B]}
    ).json()
    assert result == {
        "network": "solana",
        "results": [
            {"address": A, "source": "goplus", "status": "flagged"},
            {"address": B, "source": "goplus", "status": "unknown"},
        ],
    }


def test_dedup(service):
    client, w = service
    w.lookup = AsyncMock(return_value={"source": "goplus", "status": "no_flags"})
    result = client.post(
        "/wallet/check", headers=HEAD, json={"event": "create_deal", "addresses": [A, A]}
    ).json()
    assert len(result["results"]) == 2
    w.lookup.assert_awaited_once_with(A)


def test_provider_off(monkeypatch):
    monkeypatch.setenv("GUARD_TOKEN", "k" * 32)
    monkeypatch.setenv("WALLET_ENABLED", "1")
    monkeypatch.delenv("WALLET_GOPLUS", raising=False)
    with TestClient(guard.app, headers=HEAD) as client:
        assert client.post("/wallet/check", json={"event": "login", "addresses": [A]}).status_code == 503


@pytest.mark.parametrize("keys", [[], [A, B, C], ["0" * 44], [A + " "], ["1" * 34], ["user@site.com"]])
def test_bad_input(service, keys):
    client, _ = service
    assert (
        client.post("/wallet/check", json={"event": "login", "addresses": keys}, headers=HEAD).status_code
        == 422
    )


@pytest.mark.parametrize(
    "code,payload,expected",
    [
        (200, {}, "unknown"),
        (429, {}, "unknown"),
        (200, {"code": 1, "result": {"mixer": "1"}}, "flagged"),
        (200, {"code": 1, "result": {"mixer": "0"}}, "unknown"),
        (200, {"code": 1, "result": dict.fromkeys(advisory.FLAGS, "0")}, "no_flags"),
    ],
)
def test_goplus(monkeypatch, code, payload, expected):
    provider = advisory.GoPlus()
    reply = httpx.Response(code, json=payload, request=httpx.Request("GET", "https://example.com"))
    call = AsyncMock(return_value=reply)
    monkeypatch.setattr(httpx.AsyncClient, "get", call)
    assert asyncio.run(provider.lookup(A))["status"] == expected
    provider.requests.extend([time.monotonic()] * provider.rpm)
    assert asyncio.run(provider.lookup(A))["status"] == "unknown"
    assert call.await_count == 1


def test_disabled(monkeypatch):
    monkeypatch.setenv("GUARD_TOKEN", "k" * 32)
    monkeypatch.setenv("WALLET_ENABLED", "0")
    with TestClient(guard.app, headers=HEAD) as client:
        assert not client.get("/wallet/status").json()["enabled"]
        assert client.post("/wallet/check", json={"event": "login", "addresses": [A]}).status_code == 503


@pytest.mark.parametrize(
    "config,expected",
    [(None, 3), ("login", 1), ("create_deal", 2), ("", 0), ("other", 0), (" login , create_deal ", 3)],
)
def test_event_selection(monkeypatch, config, expected):
    monkeypatch.setenv("GUARD_TOKEN", "k" * 32)
    monkeypatch.setenv("WALLET_ENABLED", "1")
    monkeypatch.setenv("WALLET_GOPLUS", "1")
    if config is None:
        monkeypatch.delenv("WALLET_GOPLUS_EVENTS", raising=False)
    else:
        monkeypatch.setenv("WALLET_GOPLUS_EVENTS", config)
    with TestClient(guard.app, headers=HEAD) as client:
        provider = guard.app.state.wallet
        provider.lookup = AsyncMock(return_value={"source": "goplus", "status": "no_flags"})
        for event, keys in [("login", [A]), ("create_deal", [A, B])]:
            result = client.post("/wallet/check", json={"event": event, "addresses": keys})
            assert result.status_code == (200 if expected & len(keys) else 204)
        assert provider.lookup.await_count == expected


@pytest.mark.parametrize(
    "payload",
    [
        {"addresses": [A]},
        {"event": "refresh", "addresses": [A]},
        {"event": "login", "addresses": [A, B]},
        {"event": "create_deal", "addresses": [A]},
    ],
)
def test_events_rejected(service, payload):
    client, provider = service
    provider.lookup = AsyncMock()
    assert client.post("/wallet/check", json=payload, headers=HEAD).status_code == 422
    provider.lookup.assert_not_called()


def test_cooldown_log(monkeypatch, caplog):
    provider = advisory.GoPlus()
    call = AsyncMock(
        return_value=httpx.Response(429, request=httpx.Request("GET", "https://example.com/" + A))
    )
    monkeypatch.setattr(httpx.AsyncClient, "get", call)
    for key in (A, B):
        assert asyncio.run(provider.lookup(key))["status"] == "unknown"
    assert call.await_count == 1
    assert "reason=429" in caplog.text and "reason=cooldown" in caplog.text
    assert A not in caplog.text


def test_rolling_limit(monkeypatch):
    now = [0]
    provider = advisory.GoPlus(clock=lambda: now[0])
    reply = httpx.Response(
        200,
        json={"code": 1, "result": dict.fromkeys(advisory.FLAGS, "0")},
        request=httpx.Request("GET", "https://example.com"),
    )
    call = AsyncMock(return_value=reply)
    monkeypatch.setattr(httpx.AsyncClient, "get", call)
    provider.requests.extend([0] * 94)
    assert asyncio.run(provider.lookup(A))["status"] == "no_flags"
    now[0] = 59.99
    assert asyncio.run(provider.lookup(A))["status"] == "unknown"
    now[0] = 60
    assert asyncio.run(provider.lookup(A))["status"] == "no_flags"
    assert call.await_count == 2


def test_adaptive_quota(monkeypatch):
    now = [0]
    provider = advisory.GoPlus(clock=lambda: now[0])
    req = httpx.Request("GET", "https://example.com")
    busy = httpx.Response(429, headers={"Retry-After": "90"}, request=req)
    ok = httpx.Response(200, json={"code": 1, "result": {"mixer": "1"}}, request=req)
    call = AsyncMock(side_effect=[busy, ok, ok, ok])
    monkeypatch.setattr(httpx.AsyncClient, "get", call)
    asyncio.run(provider.lookup(A))
    provider.throttle("invalid")
    assert provider.limits() == {"maximum_rpm": 95, "current_rpm": 47, "pause_seconds": 90}
    now[0] = 89
    assert asyncio.run(provider.lookup(A))["status"] == "unknown"
    assert call.await_count == 1
    now[0] = 90
    asyncio.run(provider.lookup(A))
    assert provider.rpm == 47
    now[0] = 150
    asyncio.run(provider.lookup(A))
    asyncio.run(provider.lookup(A))
    assert provider.rpm == 52
    for _ in range(12):
        now[0] += 60
        provider.success()
    assert provider.rpm == 95


@pytest.mark.parametrize("rpm,expected", [("17", 17), ("0", None), ("oops", None)])
def test_env_rpm(monkeypatch, rpm, expected):
    monkeypatch.setenv("GUARD_TOKEN", "k" * 32)
    monkeypatch.setenv("WALLET_GOPLUS_RPM", rpm)
    monkeypatch.setenv("WALLET_ENABLED", "1")
    monkeypatch.setenv("WALLET_GOPLUS", "1")
    with TestClient(guard.app, headers=HEAD) as client:
        status = client.get("/wallet/status").json()
        if expected:
            assert status["limits"]["current_rpm"] == expected
        else:
            assert not status["enabled"]
