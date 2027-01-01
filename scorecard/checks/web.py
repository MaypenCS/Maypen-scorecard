"""Website checks: HTTP→HTTPS redirect, security headers, version disclosure, security.txt.

Each check makes ordinary page requests (the same as a visitor's browser). Redirects are followed
manually and only within the scanned domain and its www host.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import httpx

from ..models import Finding, PASS, WARN, FAIL, INFO, ERROR

CAT = "web"
UA = "MaypenScorecard/0.1 (+https://maypencs.net/scorecard; passive security check)"
VERSION_RE = re.compile(r"\d+\.\d+")


def fetch(client: httpx.Client, url: str, allowed: set[str], max_hops: int = 5) -> tuple[httpx.Response | None, list[str]]:
    """GET url following redirects only inside `allowed` hosts. Returns (final_response, chain)."""
    chain = [url]
    for _ in range(max_hops + 1):
        host = (urlsplit(url).hostname or "").lower()
        if host not in allowed:
            return None, chain
        resp = client.get(url, follow_redirects=False)
        loc = resp.headers.get("location")
        if resp.is_redirect and loc:
            url = urljoin(url, loc)
            chain.append(url)
            if (urlsplit(url).hostname or "").lower() not in allowed:
                return resp, chain     # off-domain redirect: stop, analyse this hop
            continue
        return resp, chain
    return resp, chain


def check_redirect(client: httpx.Client, host: str, allowed: set[str]) -> Finding:
    f = Finding("https_redirect", CAT, "HTTP redirects to HTTPS", FAIL, "high", 3,
                owner_fix="Make your website always open in secure (https) mode.",
                tech_fix=f"Configure a 301 redirect from http://{host}/ to https://{host}/ (Cloudflare: SSL/TLS → Edge Certificates → Always Use HTTPS).")
    try:
        _, chain = fetch(client, f"http://{host}/", allowed)
    except httpx.HTTPError as e:
        f.status, f.severity = INFO, "low"
        f.weight, f.detail, f.owner_fix, f.tech_fix = 0, f"Port 80 not reachable ({e.__class__.__name__}) — nothing served over plain HTTP.", "", ""
        return f
    f.data = {"chain": chain}
    if len(chain) > 1 and chain[-1].startswith("https://"):
        f.status, f.detail, f.owner_fix, f.tech_fix = PASS, " → ".join(chain), "", ""
    else:
        f.detail = f"http://{host}/ is served without redirecting to HTTPS."
    return f


def header_findings(resp: httpx.Response, host: str) -> list[Finding]:
    h = {k.lower(): v for k, v in resp.headers.items()}
    out = []

    hsts = h.get("strict-transport-security", "")
    f = Finding("hsts", CAT, "HSTS (force HTTPS)", WARN, "medium", 2,
                owner_fix="Tell browsers to always use the secure version of your site.",
                tech_fix='Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains')
    m = re.search(r"max-age=(\d+)", hsts)
    if m and int(m.group(1)) >= 15552000:
        f.status, f.detail, f.owner_fix, f.tech_fix = PASS, hsts, "", ""
    elif m:
        f.detail = f"HSTS max-age is short ({m.group(1)}s); recommended ≥ 6 months."
    else:
        f.detail = "No Strict-Transport-Security header."
    out.append(f)

    csp = h.get("content-security-policy", "")
    f = Finding("csp", CAT, "Content-Security-Policy", WARN, "low", 1,
                tech_fix="Add a Content-Security-Policy header (start with Content-Security-Policy-Report-Only to test).",
                owner_fix="Add a browser rule that limits which scripts can run on your site.")
    if csp:
        f.status, f.detail, f.owner_fix, f.tech_fix = PASS, csp[:200], "", ""
    else:
        f.detail = "No Content-Security-Policy header."
    out.append(f)

    xfo = h.get("x-frame-options", "")
    framed = "frame-ancestors" in csp
    f = Finding("clickjacking", CAT, "Clickjacking protection", WARN, "low", 1,
                tech_fix="Add X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors 'self').",
                owner_fix="Stop other websites from embedding your pages to trick visitors.")
    if xfo or framed:
        f.status, f.detail, f.owner_fix, f.tech_fix = PASS, f"X-Frame-Options: {xfo}" if xfo else "CSP frame-ancestors set", "", ""
    else:
        f.detail = "Neither X-Frame-Options nor CSP frame-ancestors is set."
    out.append(f)

    f = Finding("nosniff", CAT, "X-Content-Type-Options", WARN, "low", 1,
                tech_fix="Add X-Content-Type-Options: nosniff")
    if h.get("x-content-type-options", "").lower() == "nosniff":
        f.status, f.detail, f.tech_fix = PASS, "nosniff", ""
    else:
        f.detail = "Header missing."
    out.append(f)

    f = Finding("referrer", CAT, "Referrer-Policy", WARN, "low", 1,
                tech_fix="Add Referrer-Policy: strict-origin-when-cross-origin")
    if h.get("referrer-policy"):
        f.status, f.detail, f.tech_fix = PASS, h["referrer-policy"], ""
    else:
        f.detail = "Header missing (browsers default to strict-origin-when-cross-origin)."
    out.append(f)

    leaks = {k: h[k] for k in ("server", "x-powered-by", "x-aspnet-version", "x-generator") if k in h and VERSION_RE.search(h[k])}
    f = Finding("version_leak", CAT, "Software version disclosure", PASS, "low", 1)
    if leaks:
        f.status = WARN
        f.detail = "Headers reveal software versions: " + "; ".join(f"{k}: {v}" for k, v in leaks.items())
        f.tech_fix = "Hide version numbers (e.g. Apache 'ServerTokens Prod', nginx 'server_tokens off', PHP 'expose_php = Off', IIS: remove X-Powered-By and set <httpRuntime enableVersionHeader='false' />) and keep that software patched."
        f.owner_fix = "Your website announces exactly which software versions it runs — hide that and make sure it's up to date."
        f.data = leaks
    else:
        f.detail = "No version numbers in Server / X-Powered-By headers."
    out.append(f)
    return out


# ---------- Microsoft IIS / classic ASP.NET (NemesIIS, CVE-2026-142748) ----------
# Read only from the homepage response we already fetched: no extra requests, nothing sent that a
# browser wouldn't send. We can say a site *looks like* classic ASP.NET on IIS; we can never see
# whether it's patched, so the best result is "warn", never "fail".
ASPX_COOKIES = ("asp.net_sessionid", ".aspxauth", ".aspxanonymous", "__antixsrftoken")
BODY_MARKERS = {
    "__VIEWSTATE": "ASP.NET Web Forms ViewState field",
    "__EVENTVALIDATION": "ASP.NET Web Forms event validation field",
    "WebResource.axd": "ASP.NET WebResource.axd handler",
    "ScriptResource.axd": "ASP.NET ScriptResource.axd handler",
}
ASPX_LINK_RE = re.compile(r"""(?:href|action|src)\s*=\s*["'][^"'?#]*\.aspx\b""", re.I)


def detect_stack(resp: httpx.Response) -> dict:
    """Return {'iis': bool, 'classic': [signals], 'weak': [signals], 'core': bool}."""
    h = {k.lower(): v for k, v in resp.headers.items()}
    server = h.get("server", "").lower()
    classic, weak = [], []
    if "microsoft-iis" in server:
        weak.append(f"Server: {h['server']}")
    if "asp.net" in h.get("x-powered-by", "").lower():
        weak.append(f"X-Powered-By: {h['x-powered-by']}")   # IIS adds this even in front of ASP.NET Core
    for name in ("x-aspnet-version", "x-aspnetmvc-version"):
        if name in h:
            classic.append(f"{name}: {h[name]}")
    cookies = " ".join(v.lower() for k, v in resp.headers.multi_items() if k.lower() == "set-cookie")
    classic += [f"cookie {c}" for c in ASPX_COOKIES if c + "=" in cookies]
    body = resp.text[:200_000] if "html" in h.get("content-type", "html") else ""
    classic += [label for marker, label in BODY_MARKERS.items() if marker in body]
    if str(resp.url.path).lower().endswith(".aspx") or ASPX_LINK_RE.search(body):
        classic.append(".aspx pages")
    return {"iis": "microsoft-iis" in server, "classic": classic, "weak": weak, "core": "kestrel" in server}


IIS_TECH_FIX = (
    "1) Install Microsoft's December 8, 2026 .NET Framework security update for this server's Windows and .NET "
    "Framework versions, plus the December Windows cumulative update (it also fixes IIS2Bleed, CVE-2026-145705, in http.sys). "
    "2) Restart the server — the vulnerable code stays in memory until you do, even if your patch tool says 'installed'. "
    "3) Confirm System.Web.dll is at Microsoft's fixed build. "
    "4) If it was internet-facing and unpatched any time since Dec 8, treat it as possibly compromised: check IIS logs and "
    "w3wp.exe child processes, look for unexpected .aspx files, and regenerate the ASP.NET machineKey. "
    "Can't patch today? Put a WAF in front and restrict admin portals to VPN/IP allowlist as temporary cover."
)


def stack_finding(resp: httpx.Response) -> Finding:
    s = detect_stack(resp)
    f = Finding("iis_aspnet", CAT, "Microsoft IIS / ASP.NET (NemesIIS exposure)", INFO, "low", 0,
                data={**s, "advisory": "CVE-2026-142748"})
    if s["classic"]:
        f.status, f.severity, f.weight = WARN, "high", 2
        f.detail = ("This site shows signs of classic ASP.NET on .NET Framework, which is in scope for NemesIIS "
                    "(CVE-2026-142748), an actively exploited pre-login remote-code flaw. Seen: "
                    + "; ".join(s["classic"] + s["weak"]) + ". We can't see patch status from outside.")
        f.owner_fix = ("Your website runs on Microsoft technology targeted by an attack being used right now. Ask your IT "
                       "person or host to confirm today that the December 8 Microsoft patch is installed and the server was restarted.")
        f.tech_fix = IIS_TECH_FIX
    elif s["iis"] or s["weak"]:
        f.status, f.severity, f.weight = WARN, "medium", 1
        f.detail = ("Microsoft IIS detected (" + "; ".join(s["weak"]) + "). If this server also runs classic ASP.NET on "
                    ".NET Framework — including Exchange, SharePoint, RD Web Access or WSUS — it is in scope for NemesIIS "
                    "(CVE-2026-142748). ASP.NET Core is not affected.")
        f.owner_fix = ("Your website runs on Microsoft's web server. Ask your IT person whether it uses classic ASP.NET and, "
                       "if so, confirm the December 8 Microsoft patch is installed and the server was restarted.")
        f.tech_fix = "Check whether the ASP.NET (.NET Framework) role is enabled on this IIS server. If it is: " + IIS_TECH_FIX
    elif s["core"]:
        f.detail = "Server reports Kestrel (ASP.NET Core) — not affected by NemesIIS (CVE-2026-142748)."
    else:
        f.detail = ("No signs of Microsoft IIS or classic ASP.NET on the homepage. Not proof: a proxy or CDN can hide the "
                    "server, and other hostnames (mail, remote access) may run IIS.")
    return f


def parse_security_txt(text: str) -> dict[str, list[str]]:
    """Fields of a security.txt file (RFC 9116): field names are case-insensitive, one per line.

    Comments (#) are skipped. A PGP-signed file works too: its fields are still at line starts.
    """
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, value = line.split(":", 1)
        if " " in name.strip():
            continue
        fields.setdefault(name.strip().lower(), []).append(value.strip())
    return fields


def _parse_expires(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def check_security_txt(client: httpx.Client, host: str, allowed: set[str], now: datetime | None = None) -> Finding:
    now = now or datetime.now(timezone.utc)
    fix = f"Publish https://{host}/.well-known/security.txt as plain text with Contact: and Expires: fields (RFC 9116)."
    f = Finding("security_txt", CAT, "security.txt contact", WARN, "low", 1, tech_fix=fix,
                owner_fix="Publish a contact so people who find a security problem know how to tell you.")
    try:
        resp, _ = fetch(client, f"https://{host}/.well-known/security.txt", allowed, max_hops=2)
    except httpx.HTTPError:
        resp = None
    if resp is None or resp.status_code != 200:
        f.detail = "No /.well-known/security.txt."
        return f
    ctype = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if ctype and ctype != "text/plain":
        # Many sites answer every path with their homepage; that isn't a security.txt.
        f.detail = f"/.well-known/security.txt is served as {ctype}, not text/plain, so it isn't a valid security.txt."
        return f
    fields = parse_security_txt(resp.text[:32768])
    contacts = fields.get("contact", [])
    if not contacts:
        f.detail = "/.well-known/security.txt has no Contact: field."
        return f
    f.data = {"contact": contacts}
    expires = fields.get("expires", [])
    exp = _parse_expires(expires[0]) if len(expires) == 1 else None
    if len(expires) != 1 or exp is None:
        f.detail = ("security.txt has a Contact field but no valid Expires: field "
                    "(RFC 9116 requires exactly one, e.g. Expires: 2027-12-31T23:59:59Z).")
        f.tech_fix = "Add one Expires: line with a date less than a year ahead, and update it before it passes."
        f.owner_fix = "Your security contact file is missing its expiry date. Add one so people know it's current."
        return f
    f.data["expires"] = exp.isoformat()
    if exp <= now:
        f.detail = f"security.txt expired on {exp.date().isoformat()}, so its contact details may be out of date."
        f.tech_fix = "Update the Expires: date (less than a year ahead) and check the Contact: details are still right."
        f.owner_fix = "Your security contact file has expired. Check the contact details and update its date."
        return f
    f.status, f.owner_fix, f.tech_fix = PASS, "", ""
    f.detail = f"security.txt published with a Contact field; expires {exp.date().isoformat()}."
    return f


def run(domain: str, https_ok: dict[str, bool], client: httpx.Client) -> list[Finding]:
    allowed = {domain, f"www.{domain}"}
    hosts = [h for h in (domain, f"www.{domain}") if h in https_ok]
    if not hosts:
        return []
    primary = next((h for h in hosts if https_ok[h]), hosts[0])
    findings = [check_redirect(client, primary, allowed)]
    if not https_ok.get(primary):
        return findings
    try:
        resp, chain = fetch(client, f"https://{primary}/", allowed)
    except httpx.HTTPError as e:
        findings.append(Finding("headers", CAT, "Security headers", ERROR, detail=f"Homepage fetch failed: {e.__class__.__name__}"))
        return findings
    if resp is not None:
        findings += header_findings(resp, primary)
        findings.append(stack_finding(resp))
    findings.append(check_security_txt(client, primary, allowed))
    return findings
