"""FastAPI service for the public Maypen Scorecard.

Run:  uvicorn app.main:app --host 127.0.0.1 --port 8090
Env:
  SCORECARD_DB            sqlite path              (default ./scorecard.db)
  SCORECARD_SALT          secret used to hash IPs  (set this in production!)
  SCORECARD_TRUST_PROXY   1 to read CF-Connecting-IP / X-Forwarded-For (only behind Cloudflare/your proxy)
  SCORECARD_RATE_LIMIT    new scans per IP per hour (default 5)
  SCORECARD_CACHE_MIN     reuse a domain's result for N minutes (default 60)
  SCORECARD_RETENTION_D   delete scans older than N days (default 30)
  SCORECARD_STATS_PASSWORD  enables the private /stats page (HTTP basic auth, any username)
  SCORECARD_PQC_TOKEN       enables the read-only /api/pqc endpoint (bearer token; off when unset)
  SCORECARD_PQC_DIR         where the PQC status JSON lives (default data/pqc)
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
import threading
import time
from datetime import timedelta
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from scorecard import __version__
from scorecard.engine import BlockedTarget, scan
from scorecard.net import InvalidDomain, normalize_domain
from scorecard.report_pdf import build_pdf

from . import stats_page
from .store import Store

STATIC = Path(__file__).parent / "static"
DB = os.environ.get("SCORECARD_DB", "scorecard.db")
SALT = os.environ.get("SCORECARD_SALT", "change-me")
TRUST_PROXY = os.environ.get("SCORECARD_TRUST_PROXY") == "1"
RATE = int(os.environ.get("SCORECARD_RATE_LIMIT", "5"))
CACHE = timedelta(minutes=int(os.environ.get("SCORECARD_CACHE_MIN", "60")))
RETENTION = timedelta(days=int(os.environ.get("SCORECARD_RETENTION_D", "30")))
STATS_PASSWORD = os.environ.get("SCORECARD_STATS_PASSWORD", "")
# PQC status JSON for the Agent Command Center HUD. The endpoint is OFF (404) unless the token is set.
PQC_TOKEN = os.environ.get("SCORECARD_PQC_TOKEN", "")
PQC_DIR = Path(os.environ.get("SCORECARD_PQC_DIR", "data/pqc"))
PQC_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}\.)+[a-z]{2,63}$")
MAX_CONCURRENT = 3
SRC_RE = re.compile(r"[^a-z0-9._-]")

app = FastAPI(title="Maypen Scorecard", version=__version__, docs_url=None, redoc_url=None)
store = Store(DB)
store.purge_if_due(RETENTION)   # at startup, then at most hourly as scans are saved
slots = threading.BoundedSemaphore(MAX_CONCURRENT)
scan_fn = scan   # swapped out in tests


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.update({
        "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-Frame-Options": "DENY",
    })
    return resp


class ScanRequest(BaseModel):
    domain: str = Field(..., max_length=300)
    refresh: bool = False
    source: str = Field("", max_length=64)


class HitRequest(BaseModel):
    kind: str = Field(..., max_length=16)
    source: str = Field("", max_length=64)


def clean_source(raw: str | None) -> str:
    """Normalise a utm_source / referrer label to a short safe token."""
    s = SRC_RE.sub("", (raw or "").strip().lower())[:32]
    return s or "direct"


def client_id(request: Request) -> str:
    ip = request.client.host if request.client else "unknown"
    if TRUST_PROXY:
        ip = request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for", ip).split(",")[0].strip()
    return hashlib.sha256(f"{SALT}:{ip}".encode()).hexdigest()[:32]


@app.get("/api/health")
def health():
    return {"ok": True, "version": __version__}


@app.post("/api/scan")
def create_scan(body: ScanRequest, request: Request):
    try:
        domain = normalize_domain(body.domain)
    except InvalidDomain as e:
        raise HTTPException(400, str(e))
    if not body.refresh:
        cached = store.recent_for_domain(domain, CACHE)
        if cached:
            store.log_event("cached", clean_source(body.source), cached.get("grade"))
            return {**cached, "cached": True}
    who = client_id(request)
    if store.count_by_requester(who, timedelta(hours=1)) >= RATE:
        raise HTTPException(429, f"Limit of {RATE} new scans per hour reached — try again later.")
    if not slots.acquire(timeout=20):
        raise HTTPException(503, "Scanner is busy — try again in a minute.")
    try:
        result = scan_fn(domain)
    except InvalidDomain as e:
        raise HTTPException(400, str(e))
    except BlockedTarget as e:
        raise HTTPException(422, str(e))
    finally:
        slots.release()
    sid = store.save(result, who)
    store.purge_if_due(RETENTION)
    store.log_event("scan", clean_source(body.source), result.get("grade"))
    return {"id": sid, **result, "cached": False}


ID_RE = re.compile(r"^[0-9a-f]{32}$")


def _load(sid: str) -> dict:
    if not ID_RE.match(sid):
        raise HTTPException(404, "Scan not found")
    res = store.get(sid, max_age=RETENTION)
    if not res:
        raise HTTPException(404, f"Scan not found (results are kept for {RETENTION.days} days)")
    return res


@app.get("/api/scan/{sid}")
def get_scan(sid: str):
    return _load(sid)


@app.post("/api/hit", status_code=204)
def hit(body: HitRequest):
    """Anonymous page-visit counter (sent once per tab session by app.js)."""
    if body.kind == "visit":
        store.log_event("visit", clean_source(body.source))
    return Response(status_code=204)


@app.get("/api/scan/{sid}/report.pdf")
def get_pdf(sid: str, src: str = ""):
    res = _load(sid)
    store.log_event("pdf", clean_source(src))
    fname = f"maypen-scorecard-{res['domain']}-{res['scanned_at'][:10]}.pdf"
    return Response(build_pdf(res), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


def _stats_authorised(request: Request) -> bool:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("basic "):
        return False
    try:
        _, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
    except Exception:
        return False
    return secrets.compare_digest(pw.encode(), STATS_PASSWORD.encode())


@app.get("/stats")
def stats(request: Request):
    if not STATS_PASSWORD:
        raise HTTPException(404, "Not found")
    if not _stats_authorised(request):
        time.sleep(1)   # slow down guessing
        return Response("Authentication required", status_code=401,
                        headers={"WWW-Authenticate": 'Basic realm="Maypen stats", charset="UTF-8"'})
    html = stats_page.render(store.stats(30), __version__)
    return HTMLResponse(html, headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})


def _pqc_authorised(request: Request) -> bool:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return False
    return secrets.compare_digest(token.strip().encode(), PQC_TOKEN.encode())


def _pqc_file(name: str):
    """Read-only: serves only <name>.json directly inside PQC_DIR, never anything else."""
    if not PQC_TOKEN:
        raise HTTPException(404, "Not found")
    path = (PQC_DIR / f"{name}.json").resolve()
    if path.parent != PQC_DIR.resolve() or not path.is_file():
        raise HTTPException(404, "Not found")
    return Response(path.read_bytes(), media_type="application/json",
                    headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})


def _pqc_guard(request: Request) -> Response | None:
    if not PQC_TOKEN:
        raise HTTPException(404, "Not found")
    if not _pqc_authorised(request):
        time.sleep(1)   # slow down guessing
        return Response('{"error":"unauthorised"}', status_code=401, media_type="application/json",
                        headers={"WWW-Authenticate": 'Bearer realm="maypen-pqc"'})
    return None


@app.get("/api/pqc")
def pqc_index(request: Request):
    return _pqc_guard(request) or _pqc_file("index")


@app.get("/api/pqc/{domain}")
def pqc_domain(domain: str, request: Request):
    denied = _pqc_guard(request)
    if denied:
        return denied
    if not PQC_NAME_RE.match(domain):
        raise HTTPException(404, "Not found")
    return _pqc_file(domain)


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.exception_handler(HTTPException)
async def http_error(_: Request, exc: HTTPException):
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code)


app.mount("/static", StaticFiles(directory=STATIC), name="static")
