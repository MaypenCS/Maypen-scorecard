"""Run every passive check for one domain and assemble the scan result."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import httpx

from . import __version__
from .checks import dns_domain, exposure, mail, tls, web
from .models import Finding, ERROR
from .net import DnsLookup, Resolver, normalize_domain, public_addresses
from .scoring import remediation_plan, score


class BlockedTarget(ValueError):
    pass


def _safe(fn, *args, fid: str, category: str):
    try:
        return fn(*args)
    except Exception as e:  # one broken check must never sink the whole scan
        return [Finding(fid, category, f"{fid} check", ERROR, detail=f"Check failed: {e.__class__.__name__}: {e}")]


def scan(raw_domain: str, resolver: DnsLookup | None = None, client: httpx.Client | None = None) -> dict:
    domain = normalize_domain(raw_domain)
    resolver = resolver or Resolver()
    own_client = client is None
    client = client or httpx.Client(timeout=8, headers={"User-Agent": web.UA}, verify=True)
    started = datetime.now(timezone.utc)
    try:
        ips, blocked = {}, []
        for host in (domain, f"www.{domain}"):
            pub, priv = public_addresses(resolver, host)
            blocked += priv
            # Never connect to a host with *any* non-public address (avoids split-horizon tricks).
            ips[host] = [] if priv else pub
        if blocked and not any(ips.values()):
            raise BlockedTarget("This domain points to private or reserved addresses and can't be scanned.")

        with ThreadPoolExecutor(max_workers=5) as pool:
            f_mail = pool.submit(_safe, mail.run, resolver, domain, fid="mail", category="email")
            f_dns = pool.submit(_safe, dns_domain.run, resolver, domain, client, fid="dns", category="dns")
            f_exp = pool.submit(_safe, exposure.run, domain, client, fid="exposure", category="exposure")
            f_tls = pool.submit(lambda: tls.run(domain, ips))
            try:
                tls_findings, https_ok = f_tls.result()
            except Exception as e:
                tls_findings, https_ok = [Finding("tls", "web", "TLS check", ERROR, detail=str(e))], {}
            web_findings = _safe(web.run, domain, https_ok, client, fid="web", category="web")
            findings: list[Finding] = f_mail.result() + tls_findings + web_findings + f_dns.result() + f_exp.result()
    finally:
        if own_client:
            client.close()

    result = score(findings)
    return {
        "domain": domain,
        "scanned_at": started.isoformat(timespec="seconds"),
        "duration_s": round((datetime.now(timezone.utc) - started).total_seconds(), 1),
        "scanner_version": __version__,
        "mode": "passive",
        **result,
        "findings": [f.to_dict() for f in findings],
        "plan": remediation_plan(findings),
    }
