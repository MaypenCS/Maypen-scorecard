"""Public exposure: subdomains listed in Certificate Transparency logs (crt.sh).

Fully passive — we read public CT logs and never contact the subdomains themselves.
"""
from __future__ import annotations

import re

import httpx

from ..models import Finding, PASS, WARN, INFO, ERROR

CAT = "exposure"
CRT_URL = "https://crt.sh/"
RISKY = re.compile(r"(^|[.-])(dev|develop|staging|stage|stg|test|testing|qa|uat|beta|old|legacy|backup|bak|"
                   r"admin|administrator|panel|cpanel|whm|plesk|portal|vpn|remote|rdp|citrix|jenkins|gitlab|git|"
                   r"jira|confluence|grafana|kibana|phpmyadmin|db|sql|mysql|internal|intranet|ftp|sftp)([.-]|$)")


def parse_ct(entries: list[dict], domain: str) -> list[str]:
    names: set[str] = set()
    for e in entries:
        for n in str(e.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.").rstrip(".")
            if n == domain or n.endswith("." + domain):
                names.add(n)
    return sorted(names)


def check_ct(domain: str, client: httpx.Client) -> Finding:
    f = Finding("ct_subdomains", CAT, "Subdomains in public certificate logs", INFO, "medium", 3)
    try:
        resp = client.get(CRT_URL, params={"q": f"%.{domain}", "output": "json", "exclude": "expired"}, timeout=25)
        resp.raise_for_status()
        names = parse_ct(resp.json(), domain)
    except (httpx.HTTPError, ValueError) as e:
        f.status, f.weight = ERROR, 0
        f.detail = f"Certificate Transparency lookup unavailable ({e.__class__.__name__}); try again later."
        return f
    risky = [n for n in names if n not in (domain, f"www.{domain}") and RISKY.search(n.removesuffix("." + domain))]
    f.data = {"count": len(names), "subdomains": names[:100], "risky": risky[:50]}
    if risky:
        f.status = WARN
        f.detail = (f"{len(names)} hostnames found in certificate logs; {len(risky)} look like admin, test or remote-access "
                    f"systems: {', '.join(risky[:8])}{'…' if len(risky) > 8 else ''}")
        f.owner_fix = "Some of your systems that sound internal (admin, test, VPN…) are publicly listed. Confirm each one is meant to be online and protected."
        f.tech_fix = "Review each flagged host: decommission unused ones, put admin/dev behind VPN or Cloudflare Access, require MFA."
    else:
        f.status = PASS
        f.detail = f"{len(names)} hostnames in certificate logs; none look like exposed admin or test systems."
    return f


def run(domain: str, client: httpx.Client) -> list[Finding]:
    return [check_ct(domain, client)]
