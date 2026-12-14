"""Public exposure: subdomains listed in Certificate Transparency logs (crt.sh).

Fully passive — we read public CT logs and never contact the subdomains themselves.
"""
from __future__ import annotations

import re
import time

import httpx

from ..models import Finding, PASS, WARN, INFO, ERROR

CAT = "exposure"
CRT_URL = "https://crt.sh/"
RISKY = re.compile(r"(^|[.-])(dev|develop|staging|stage|stg|test|testing|qa|uat|beta|old|legacy|backup|bak|"
                   r"admin|administrator|panel|cpanel|whm|plesk|portal|vpn|remote|rdp|citrix|jenkins|gitlab|git|"
                   r"jira|confluence|grafana|kibana|phpmyadmin|db|sql|mysql|internal|intranet|ftp|sftp|"
                   r"owa|exchange|rdweb|rdgateway|rdgw|wsus|sharepoint)([.-]|$)")
# Portals that usually run IIS + classic ASP.NET: in scope for NemesIIS (CVE-2026-142748) if unpatched.
MS_PORTAL = re.compile(r"(^|[.-])(owa|exchange|rdweb|rdgateway|rdgw|remote|wsus|sharepoint|citrix)([.-]|$)")


def parse_ct(entries: list[dict], domain: str) -> list[str]:
    names: set[str] = set()
    for e in entries:
        for n in str(e.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.").rstrip(".")
            if n == domain or n.endswith("." + domain):
                names.add(n)
    return sorted(names)


CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"


def _crtsh(domain: str, client: httpx.Client) -> list[str]:
    last: Exception | None = None
    for attempt in range(3):  # crt.sh is busy and often answers 502/503 on the first try
        try:
            resp = client.get(CRT_URL, params={"q": f"%.{domain}", "output": "json", "exclude": "expired"},
                              timeout=25, follow_redirects=True)
            resp.raise_for_status()
            return parse_ct(resp.json(), domain)
        except (httpx.HTTPError, ValueError) as e:
            last = e
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
    raise last or RuntimeError("crt.sh failed")


def _certspotter(domain: str, client: httpx.Client) -> list[str]:
    resp = client.get(CERTSPOTTER_URL, params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                      timeout=20, follow_redirects=True)
    resp.raise_for_status()
    return parse_ct([{"name_value": "\n".join(i.get("dns_names", []))} for i in resp.json()], domain)


def check_ct(domain: str, client: httpx.Client) -> Finding:
    f = Finding("ct_subdomains", CAT, "Subdomains in public certificate logs", INFO, "medium", 3)
    names = None
    for source in (_crtsh, _certspotter):
        try:
            names = source(domain, client)
            break
        except (httpx.HTTPError, ValueError, RuntimeError):
            continue
    if names is None:
        f.status, f.weight = ERROR, 0
        f.detail = "Certificate Transparency logs were unavailable (crt.sh and Cert Spotter); try again later."
        return f
    risky = [n for n in names if n not in (domain, f"www.{domain}") and RISKY.search(n.removesuffix("." + domain))]
    ms = [n for n in risky if MS_PORTAL.search(n.removesuffix("." + domain))]
    f.data = {"count": len(names), "subdomains": names[:100], "risky": risky[:50], "ms_portals": ms[:50]}
    if risky:
        f.status = WARN
        f.detail = (f"{len(names)} hostnames found in certificate logs; {len(risky)} look like admin, test or remote-access "
                    f"systems: {', '.join(risky[:8])}{'…' if len(risky) > 8 else ''}")
        if ms:
            f.detail += (f". {', '.join(ms[:5])} look{'s' if len(ms) == 1 else ''} like Microsoft portals (Outlook web, "
                         "Remote Desktop, WSUS, SharePoint, Citrix) — check they have the December 8 NemesIIS patch and were restarted")
        f.owner_fix = "Some of your systems that sound internal (admin, test, VPN…) are publicly listed. Confirm each one is meant to be online and protected."
        f.tech_fix = "Review each flagged host: decommission unused ones, put admin/dev behind VPN or Cloudflare Access, require MFA."
    else:
        f.status = PASS
        f.detail = f"{len(names)} hostnames in certificate logs; none look like exposed admin or test systems."
    return f


def run(domain: str, client: httpx.Client) -> list[Finding]:
    return [check_ct(domain, client)]
