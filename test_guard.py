import io
import asyncio
import zipfile
import os
from unittest.mock import AsyncMock
import pytest
import httpx
from fastapi.testclient import TestClient
from PIL import Image
import guard


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("GUARD_TOKEN", "k" * 32)
    guard.cache.clear()
    with TestClient(guard.app, headers={"Authorization": "Bearer " + "k" * 32}) as c:
        yield c


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org",
        "https://user@example.org",
        "https://127.0.0.1",
        "https://[::1]",
        "https://bit.ly/1",
        "https://electra.net",
        "https://test.internal",
        "https://example.org:8080",
        "https://example.org/?url=https%3A%2F%2Fa.com",
    ],
)
def test_bad_link(client, url):
    assert client.post("/link", json={"url": url}).status_code == 422


def test_web_risk(client, monkeypatch):
    url = "https://drive.google.com/file/d/SECRET?credential=x"
    monkeypatch.delenv("WEB_RISK_KEY", raising=False)
    assert client.post("/link", json={"url": url}).status_code == 503
    monkeypatch.setenv("WEB_RISK_KEY", "offline")
    get = AsyncMock(return_value=httpx.Response(200, json={}, request=httpx.Request("GET", "https://example.com")))
    monkeypatch.setattr(httpx.AsyncClient, "get", get)
    for _ in range(2):
        assert client.post("/link", json={"url": url}).json()["scope"] == "host"
    assert get.await_count == 1 and get.call_args.kwargs["params"]["uri"] == "https://drive.google.com/"
    get.return_value = httpx.Response(200, json={"threat": {}}, request=httpx.Request("GET", "https://example.com"))
    assert client.post("/link", json={"url": url, "refresh": True}).status_code == 422
    assert client.post("/link", json={"url": url}).status_code == 422


@pytest.mark.parametrize(
    "name,data",
    [
        ("a.exe", b"text"),
        ("x.txt", b"MZbinary"),
        ("x.png", b"x"),
        ("x.zip", b"x"),
        ("x.ts", b"hi"),
        ("x.csv", b"=cmd"),
        ("a.pdf", b"x"),
        ("../a.txt", b"ok"),
    ],
)
def test_reject(client, monkeypatch, name, data):
    monkeypatch.setattr(guard, "antivirus", AsyncMock())
    assert client.post("/scan", params=dict(name=name, purpose="buyer"), content=data).status_code == 422


def test_upload(client, monkeypatch):
    url = "/scan?purpose=image&name=test.png"
    assert client.post(url, headers={"Authorization": ""}, content=b"a").status_code == 403
    monkeypatch.setattr(guard, "antivirus", AsyncMock(side_effect=OSError()))
    assert client.post(url, content=b"a").status_code == 503
    monkeypatch.setattr(guard, "antivirus", AsyncMock())
    f = io.BytesIO()
    Image.new("RGB", (2, 2)).save(f, "PNG")
    response = client.post(url, content=f.getvalue() + b"metadata")
    assert response.status_code == 200 and b"metadata" not in response.content


@pytest.mark.parametrize("name,code", [("src/main.ts", 200), ("../secret", 422), ("app.exe", 422), ("x.zip", 422)])
def test_zip(name, code, client, monkeypatch):
    monkeypatch.setattr(guard, "antivirus", AsyncMock())
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w") as z:
        z.writestr(name, b"text")
    assert client.post("/scan?purpose=delivery&name=src.zip", content=f.getvalue()).status_code == code


@pytest.mark.skipif(not os.getenv("CLAMD_PORT"), reason="local ClamAV integration")
def test_clamd():
    asyncio.run(guard.antivirus(b"hello world"))
    with pytest.raises(guard.HTTPException) as err:
        asyncio.run(guard.antivirus(rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"))
    assert err.value.status_code == 422


def test_local_checks_never_claim_reputation(client, monkeypatch):
    monkeypatch.setenv("DEVNET_LOCAL_LINKS", "1")
    monkeypatch.delenv("WEB_RISK_KEY", raising=False)
    assert client.post("/link", json={"url": "https://bit.ly/x"}).status_code == 422
    response = client.post("/link", json={"url": "https://example.org"})
    assert response.json() == {"host": "example.org", "scope": "unverified", "external": True, "checked": False}


def test_gif_delivery_preserves_animation_and_discards_metadata(client, monkeypatch):
    frames = [Image.new("RGB", (12, 12), color) for color in ("red", "blue", "green")]
    buf = io.BytesIO()
    frames[0].save(buf, "GIF", save_all=True, append_images=frames[1:], loop=0,
                   duration=[80, 120, 60], comment=b"private comment")
    raw = buf.getvalue() + b"trailing data"
    tier, clean = guard.inspect_file(raw, "cover.gif", "image")
    assert tier == "standard" and b"private comment" not in clean and b"trailing data" not in clean
    with Image.open(io.BytesIO(clean)) as image:
        assert image.info["loop"] == 0
        assert guard.gif_frames(image) == [80, 120, 60]
    monkeypatch.setattr(guard, "antivirus", AsyncMock())
    assert client.post("/scan?purpose=image&name=cover.jpg", content=raw).status_code == 422


def test_gif_rejects_excessive_frames():
    frames = [Image.new("RGB", (2, 2), color) for color in ("red", "blue")]
    buf = io.BytesIO()
    frames[0].save(buf, "GIF", save_all=True, append_images=[frames[i % 2] for i in range(1, 257)])
    with pytest.raises(guard.HTTPException) as exc:
        guard.inspect_file(buf.getvalue(), "cover.gif", "image")
    assert exc.value.status_code == 422
