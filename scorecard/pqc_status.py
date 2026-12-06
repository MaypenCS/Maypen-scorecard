"""PQC status job for the Agent Command Center (L1).

    python -m scorecard.pqc_status --out /opt/maypen-scorecard/data/pqc

Scans MaypenCS's own domains (maypencs.net, home-plate.cloud, maypen.ca by default) and writes one
JSON file per domain plus index.json:

    {domain, scanned_at, tls_versions, pq_hybrid, cert_valid, cert_expires, status, reasons[]}

Passive only: a handful of ordinary TLS handshakes to port 443 of each domain's first public
address (the same probes the Scorecard already runs). No port scans, no attack traffic.

Status rules (approved scope, 6 Dec 2026):
  red   - TLS 1.1 or lower accepted, OR the certificate is invalid, OR the scan failed
  amber - no hybrid PQ key exchange (X25519MLKEM768), OR the certificate expires in under 30 days
  green - all checks pass
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .checks import pqc, tls
from .net import is_public_ip, normalize_domain

DEFAULT_DOMAINS = ("maypencs.net", "home-plate.cloud", "maypen.ca")
EXPIRY_WARN = timedelta(days=30)
GREEN, AMBER, RED = "green", "amber", "red"
_RANK = {GREEN: 0, AMBER: 1, RED: 2}
LEGACY = "TLSv1.1-or-lower"


def evaluate(rec: dict, now: datetime | None = None) -> tuple[str, list[str]]:
    """Apply the status rules to a scan record. Pure function (no network)."""
    now = now or datetime.now(timezone.utc)
    red: list[str] = []
    amber: list[str] = []
    if rec.get("scan_error"):
        red.append(f"scan failed: {rec['scan_error']}")
    else:
        if rec.get("legacy_tls") is True or LEGACY in (rec.get("tls_versions") or []):
            red.append("legacy TLS (1.1 or lower) accepted")
        if not rec.get("cert_valid"):
            why = rec.get("cert_error")
            red.append("certificate invalid" + (f": {why}" if why else ""))
        if not rec.get("pq_hybrid"):
            amber.append("no hybrid post-quantum key exchange (X25519MLKEM768)")
        exp = rec.get("cert_expires")
        if exp and rec.get("cert_valid"):
            left = datetime.fromisoformat(exp) - now
            if left < EXPIRY_WARN:
                amber.append(f"certificate expires in {max(left.days, 0)} days")
    if red:
        return RED, red + amber
    if amber:
        return AMBER, amber
    return GREEN, []


def _first_public_ip(host: str) -> str:
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    ips = [i[4][0] for i in infos]
    public = [ip for ip in ips if is_public_ip(ip)]
    if not public:
        raise OSError(f"{host} has no public address")
    v4 = [ip for ip in public if ":" not in ip]
    return (v4 or public)[0]


def _accepts_tls12(ip: str, host: str) -> bool | None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    except (ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((ip, 443), timeout=tls.TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=host):
                return True
    except ssl.SSLError:
        return False
    except OSError:
        return None


def scan_domain(domain: str, now: datetime | None = None) -> dict:
    """Scan one domain and return the status record. Never raises."""
    now = now or datetime.now(timezone.utc)
    rec: dict = {"domain": domain, "scanned_at": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                 "tls_versions": [], "pq_hybrid": False, "cert_valid": False, "cert_expires": None}
    try:
        host = normalize_domain(domain)
        ip = _first_public_ip(host)
        t = tls.probe(ip, host)
        if not t.get("ok") and not t.get("cert"):
            raise OSError(t.get("error") or "no TLS answer on port 443")
        versions = set()
        if t.get("version"):
            versions.add(t["version"])
        if _accepts_tls12(ip, host):
            versions.add("TLSv1.2")
        legacy = tls.legacy_tls_accepted(ip, host)
        if legacy:
            versions.add(LEGACY)
        rec["legacy_tls"] = legacy
        if legacy is None:
            # Not a failure: this machine's OpenSSL can't offer TLS 1.0/1.1, so it couldn't be tested.
            rec.setdefault("notes", []).append("legacy TLS 1.0/1.1 not testable from this scanner")
        rec["tls_versions"] = sorted(versions, reverse=True)
        rec["cert_valid"] = bool(t.get("ok"))
        if not t.get("ok"):
            rec["cert_error"] = t.get("error")
        cert = t.get("cert")
        if cert and cert.get("not_after"):
            rec["cert_expires"] = cert["not_after"].astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        p = pqc.probe(ip, host)
        rec["pq_hybrid"] = bool(p.get("pq"))
        rec["kex_group"] = p.get("group")
        if not p.get("ok"):
            rec.setdefault("notes", []).append(f"PQ probe: {p.get('error')}")
    except Exception as e:  # noqa: BLE001 - any failure is a red "scan failed", never a crash
        rec["scan_error"] = f"{e.__class__.__name__}: {e}"
    rec["status"], rec["reasons"] = evaluate(_for_eval(rec), now)
    return _public(rec)


def _for_eval(rec: dict) -> dict:
    r = dict(rec)
    if r.get("cert_expires"):
        r["cert_expires"] = r["cert_expires"].replace("Z", "+00:00")
    return r


def _public(rec: dict) -> dict:
    """Keep the published shape stable: the scope fields first, extras after."""
    keys = ("domain", "scanned_at", "tls_versions", "pq_hybrid", "cert_valid", "cert_expires", "status", "reasons")
    out = {k: rec.get(k) for k in keys}
    for k in ("kex_group", "notes"):
        if rec.get(k):
            out[k] = rec[k]
    return out


def worst(statuses) -> str:
    return max(statuses, key=lambda s: _RANK.get(s, 2), default=RED)


def _write_json(path: Path, data) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def run(domains, out: Path, now: datetime | None = None, scanner=scan_domain) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    records = [scanner(d, now) if now else scanner(d) for d in domains]
    for r in records:
        _write_json(out / f"{r['domain']}.json", r)
    index = {"generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
             "worst": worst(r["status"] for r in records), "domains": records}
    _write_json(out / "index.json", index)
    return index


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m scorecard.pqc_status", description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, type=Path, help="directory for <domain>.json and index.json")
    ap.add_argument("domains", nargs="*", default=list(DEFAULT_DOMAINS),
                    help="domains MaypenCS owns (default: %(default)s)")
    a = ap.parse_args(argv)
    index = run(a.domains, a.out)
    for r in index["domains"]:
        print(f"{r['domain']:<20} {r['status']:<6} {'; '.join(r['reasons']) or 'all checks pass'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
