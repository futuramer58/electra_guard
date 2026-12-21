"""Internal service. Receives bytes, never fetches untrusted URLs, owns no wallet or S3 keys."""

import asyncio
import hashlib
import hmac
import io
import os
import re
import struct
import subprocess
import time
import zipfile
from pathlib import PurePosixPath
from urllib.parse import urlsplit, unquote

import httpx
import wallet
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request, Response
from PIL import Image, ImageOps
from pypdf import PdfReader
from pydantic import BaseModel, Field

MB = 1024**2
CAP = {"image": 8, "buyer": 12, "seller": 32, "delivery": 128, "product": 128}
IMAGES = {"jpg": "JPEG", "jpeg": "JPEG", "png": "PNG", "webp": "WEBP", "gif": "GIF"}
DOCS = {"pdf", "xlsx", "docx", "pptx", "txt", "csv"}
SOURCE = set(
    "py rs ts js jsx tsx css sql java kt swift cpp c h go rb php md json yaml yml toml vue scss dart sh".split()
)
MEDIA = set("mp4 mov webm mp3 wav flac psd psb fig blend obj fbx prproj aep ai eps zip 7z rar".split())
BLOCKED = set("exe dll msi bat cmd ps1 lnk scr com apk dmg iso vbs hta jar app reg pif sys".split())
Image.MAX_IMAGE_PIXELS = 18000000
gate = asyncio.Semaphore(1)
cache = {}


def authorize(authorization: str = Header("")):
    secret = os.getenv("GUARD_TOKEN", "")
    if len(secret) < 32 or not hmac.compare_digest(authorization.encode(), ("Bearer " + secret).encode()):
        raise HTTPException(403)


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(authorize)], lifespan=wallet.lifespan)
app.include_router(wallet.router)
media = APIRouter()


def check(condition, detail="Unsupported or unsafe file"):
    if not condition:
        raise HTTPException(422, detail)


async def antivirus(data):
    async with asyncio.timeout(95):
        reader, writer = await asyncio.open_connection(
            os.getenv("CLAMD_HOST", "clamav"), int(os.getenv("CLAMD_PORT", "3310"))
        )
        try:
            writer.write(b"zINSTREAM\0")
            for offset in range(0, len(data), 65536):
                part = data[offset : offset + 65536]
                writer.write(struct.pack(">I", len(part)) + part)
                await writer.drain()
            writer.write(bytes(4))
            await writer.drain()
            reply = await reader.readuntil(b"\0")
            if reply.endswith(b" FOUND\0"):
                raise HTTPException(422, "Threat or scanner limit detected")
            if reply != b"stream: OK\0":
                raise HTTPException(503, "Incomplete scan")
        finally:
            writer.close()
            await writer.wait_closed()


def archive(data, ext):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        items = z.infolist()
        check(len(items) <= 2000 and sum(i.file_size for i in items) <= 256 * MB)
        if ext != "zip":
            check(
                {"docx": "word/document.xml", "xlsx": "xl/workbook.xml", "pptx": "ppt/presentation.xml"}[ext]
                in z.namelist()
            )
        for item in items:
            path = PurePosixPath(item.filename.lower().replace("\\", "/"))
            check(not path.is_absolute() and ".." not in path.parts and ":" not in str(path))
            check(not item.flag_bits & 1 and (item.external_attr >> 28) != 10)
            check(path.suffix[1:] not in BLOCKED | {"zip", "7z", "rar", "gz", "tar", "bin", "svg", "html"})
            if ext != "zip":
                check(item.file_size <= 24 * MB and path.suffix not in {".js", ".vbs", ".xmlm"})
                if path.suffix in {".rels", ".xml"}:
                    xml = z.read(item).lower().replace(b"\0", b"")
                    check(
                        not any(
                            t in xml
                            for t in (b"external", b"oleobject", b"ddeauto", b"webservice(", b"<!entity", b"vbaproject")
                        )
                    )
        check(z.testzip() is None)


def gif_frames(image):
    # Bound work before decoding each frame and never keep the whole animation in RAM.
    dimensions = image.size
    check(image.width * image.height <= Image.MAX_IMAGE_PIXELS)
    durations = []
    for index in range(257):
        try:
            image.seek(index)
        except EOFError:
            return durations
        check(index < 256 and image.size == dimensions and image.width * image.height * (index + 1) <= 100_000_000)
        image.load()
        durations.append(image.info.get("duration", 0))
    raise HTTPException(422, "Too many GIF frames")


def clean_gif(image, data, purpose):
    # Preserve frame timing and disposal. Re-encoding hundreds of RGBA frames at
    # once can exhaust the host. Strip arbitrary extensions and trailing bytes.
    check(len(data) <= CAP["image"] * MB)
    durations = gif_frames(image)
    try:
        result = subprocess.run(
            ["gifsicle", "--no-comments", "--no-names", "--no-extensions"],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=10, env={"PATH": os.environ.get("PATH", os.defpath)},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise HTTPException(503, "GIF processing unavailable") from None
    check(result.returncode == 0 and 0 < len(result.stdout) <= min(CAP[purpose], CAP["image"]) * MB)
    with Image.open(io.BytesIO(result.stdout), formats=["GIF"]) as output:
        check(output.size == image.size and gif_frames(output) == durations)
    return "standard", result.stdout


def inspect_file(data, name, purpose):
    ext = name.lower().rpartition(".")[2]
    check(0 < len(name) <= 150 and name.isprintable() and not re.search(r"[/\\:]", name) and "." in name)
    check(ext in IMAGES or purpose != "image" and (ext in DOCS or purpose != "buyer" and ext in SOURCE | MEDIA))
    check(not data.startswith((b"MZ", b"\x7fELF")))
    if ext in IMAGES:
        with Image.open(io.BytesIO(data), formats=[IMAGES[ext]]) as im:
            if ext == "gif":
                return clean_gif(im, data, purpose)
            check(im.width * im.height <= Image.MAX_IMAGE_PIXELS and getattr(im, "n_frames", 1) == 1)
            im = ImageOps.exif_transpose(im)
            clean = im.convert("RGB" if ext in ("jpg", "jpeg") else "RGBA")
            clean.info.clear()
            out = io.BytesIO()
            clean.save(out, IMAGES[ext], quality=92)
            check(out.tell() <= CAP[purpose] * MB)
            return "standard", out.getvalue()
    if ext in {"zip", "docx", "pptx", "xlsx"}:
        archive(data, ext)
    elif ext == "pdf":
        check(data.startswith(b"%PDF-"))
        pdf = PdfReader(io.BytesIO(data), strict=True)
        check(not pdf.is_encrypted and 0 < len(pdf.pages) <= 500)
        for generation, table in pdf.xref.items():
            for n in table:
                if n:
                    from pypdf.generic import IndirectObject

                    obj = pdf.get_object(IndirectObject(n, generation, pdf))
                    if isinstance(obj, dict):
                        check(
                            not set(obj).intersection(
                                {
                                    "/JS",
                                    "/JavaScript",
                                    "/AA",
                                    "/OpenAction",
                                    "/EmbeddedFiles",
                                    "/EF",
                                    "/XFA",
                                    "/RichMediaContent",
                                }
                            )
                        )
                        check(
                            obj.get("/S")
                            not in ("/Launch", "/JavaScript", "/SubmitForm", "/GoToR", "/URI", "/ImportData")
                        )
    elif ext in SOURCE | {"txt", "csv", "obj"}:
        value = data.decode("utf-8-sig")
        check("\0" not in value)
        if ext == "csv":
            import csv

            check(
                all(
                    not v.lstrip().startswith(("=", "+", "-", "@"))
                    for row in csv.reader(io.StringIO(value))
                    for v in row
                )
            )
    elif ext in {"mp4", "mov"}:
        check(data[4:8] == b"ftyp")
    elif ext in {"psd", "psb"}:
        check(data.startswith(b"8BPS"))
    elif ext in {"rar", "7z"}:
        raise HTTPException(422, "Use an unencrypted ZIP archive")
    else:
        magic = {
            "webm": (b"\x1aE\xdf\xa3",),
            "mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"),
            "wav": (b"RIFF",),
            "flac": (b"fLaC",),
            "blend": (b"BLENDER",),
            "fig": (b"fig-",),
            "aep": (b"RIFX",),
            "fbx": (b"Kaydara", b"; FBX"),
            "eps": (b"%!PS",),
            "ai": (b"%PDF-", b"%!PS"),
            "prproj": (b"\x1f\x8b", b"<?xml"),
        }
        check(data.startswith(magic[ext]))
    return ("standard" if ext == "txt" else "deep"), data


@media.post("/scan")
async def scan(request: Request, name: str, purpose: str):
    check(purpose in CAP)
    async with gate:
        data = bytearray()
        async for chunk in request.stream():
            check(len(data) + len(chunk) <= CAP[purpose] * MB)
            data.extend(chunk)
        check(data)
        try:
            raw = bytes(data)
            await antivirus(raw)
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            raise HTTPException(503, "Antivirus unavailable")
        try:
            policy, result = await asyncio.to_thread(inspect_file, raw, name, purpose)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(422, "Invalid file format") from None
        return Response(
            result,
            media_type="application/octet-stream",
            headers={"X-Review": policy, "X-Digest": hashlib.sha256(result).hexdigest()},
        )


class Link(BaseModel):
    url: str = Field(max_length=2048)
    refresh: bool = False


@media.post("/link")
async def link(info: Link):
    try:
        url = urlsplit(info.url)
        host = (url.hostname or "").lower()
        check(
            url.scheme == "https" and url.port in (None, 443) and "@" not in url.netloc and "\\" not in info.url,
            "HTTPS links only",
        )
        check(info.url.isprintable() and not re.search(r"\s", info.url))
        check(
            re.fullmatch(r"(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}", host) and "xn--" not in host,
            "Invalid or ambiguous domain",
        )
    except ValueError:
        raise HTTPException(422, "Invalid URL")
    denied = {
        "localhost",
        "internal",
        "local",
        "test",
        "invalid",
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "rb.gy",
        "goo.gl",
        "shorturl.at",
    }
    denied.update(filter(None, os.getenv("DENY_DOMAINS", "").lower().split(",")))
    check(not any(host == d or host.endswith("." + d) for d in denied), "Restricted domain")
    check(
        not re.search(r"(?:^|[.-])(?:electr[a4]|e1ectra|metamask|phantom|solflare|walletconnect)[.-]", host)
        or any(
            host == d or host.endswith("." + d)
            for d in (
                "electra.market",
                "metamask.io",
                "phantom.com",
                "phantom.app",
                "solflare.com",
                "walletconnect.com",
            )
        ),
        "Check the domain",
    )
    check(
        not re.search(r"https?://|(?:^|/)(?:redirect|out|away)(?:/|$)", unquote(url.path + "?" + url.query), re.I),
        "Redirect links are restricted",
    )
    if os.getenv("DEVNET_LOCAL_LINKS") == "1":
        return {"host": host, "scope": "unverified", "external": True, "checked": False}
    # Never send private share paths, credentials or query parameters to third parties.
    private = bool(
        url.query
        or url.fragment
        or host in {"drive.google.com", "docs.google.com"}
        or re.search(r"[\w-]{24,}", url.path)
    )
    target = "https://" + host + ("/" if private else url.path or "/")
    key = hashlib.sha256(target.encode()).digest()
    if info.refresh or cache.get(key, 0) < time.monotonic():
        cache.pop(key, None)
        token = os.getenv("WEB_RISK_KEY")
        if not token:
            raise HTTPException(503, "Link checks unavailable")
        async with httpx.AsyncClient(timeout=3, trust_env=False) as client:
            try:
                res = await client.get(
                    "https://webrisk.googleapis.com/v1/uris:search",
                    params={"uri": target, "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]},
                    headers={"X-Goog-Api-Key": token},
                )
                res.raise_for_status()
                body = res.json()
            except (httpx.HTTPError, ValueError):
                raise HTTPException(503, "Link checks unavailable") from None
            if body != {}:
                cache.pop(key, None)
                raise HTTPException(422, "Link blocked")
            if len(cache) >= 8192:
                cache.clear()
            cache[key] = time.monotonic() + 180
    return {"host": host, "scope": "host" if private else "url", "external": True}


if os.getenv("WALLET_ONLY") != "1":
    app.include_router(media)
