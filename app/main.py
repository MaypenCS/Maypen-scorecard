"""FastAPI service for the public Maypen Scorecard.

Run:  uvicorn app.main:app --host 127.0.0.1 --port 8090
Env:
  SCORECARD_DB            sqlite path              (default ./scorecard.db)
  SCORECARD_SALT          secret used to hash IPs  (set this in production!)
  SCORECARD_TRUST_PROXY   1 to read CF-Connecting-IP / X-Forwarded-For (only behind Cloudflare/your proxy)
  SCORECARD_RATE_LIMIT    new scans per IP per hour (default 5)
  SCORECARD_CACHE_MIN     reuse a domain's result for N minutes (default 60)
  SCORECARD_RETENTION_D   delete scans older than N days (default 30)
"""
from __future__ import annotations

import hashlib
import os
import re
import threading
from datetime import timedelta
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from scorecard import __version__
from scorecard.engine import BlockedTarget, scan
from scorecard.net import InvalidDomain, normalize_domain
from scorecard.report_pdf import build_pdf

from .store import Store

STATIC = Path(__file__).parent / "static"
DB = os.environ.get("SCORECARD_DB", "scorecard.db")
SALT = os.environ.get("SCORECARD_SALT", "change-me")
TRUST_PROXY = os.environ.get("SCORECARD_TRUST_PROXY") == "1"
RATE = int(os.environ.get("SCORECARD_RATE_LIMIT", "5"))
CACHE = timedelta(minutes=int(os.environ.get("SCORECARD_CACHE_MIN", "60")))
RETENTION = timedelta(days=int(os.environ.get("SCORECARD_RETENTION_D", "30")))
MAX_CONCURRENT = 3

app = FastAPI(title="Maypen Scorecard", version=__version__, docs_url=None, redoc_url=None)
store = Store(DB)
store.purge(RETENTION)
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
    return {"id": sid, **result, "cached": False}


ID_RE = re.compile(r"^[0-9a-f]{32}$")


def _load(sid: str) -> dict:
    if not ID_RE.match(sid):
        raise HTTPException(404, "Scan not found")
    res = store.get(sid)
    if not res:
        raise HTTPException(404, "Scan not found (results are kept for 30 days)")
    return res


@app.get("/api/scan/{sid}")
def get_scan(sid: str):
    return _load(sid)


@app.get("/api/scan/{sid}/report.pdf")
def get_pdf(sid: str):
    res = _load(sid)
    fname = f"maypen-scorecard-{res['domain']}-{res['scanned_at'][:10]}.pdf"
    return Response(build_pdf(res), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.exception_handler(HTTPException)
async def http_error(_: Request, exc: HTTPException):
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code)


app.mount("/static", StaticFiles(directory=STATIC), name="static")
