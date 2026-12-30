"""DNS & domain checks: nameserver redundancy, DNSSEC, CAA, registration expiry."""
from __future__ import annotations

from datetime import datetime, timezone

import httpx

from ..models import Finding, PASS, WARN, FAIL, INFO, ERROR
from ..net import DnsLookup, DnsError

CAT = "dns"
RDAP_URL = "https://rdap.org/domain/{}"


def check_ns(r: DnsLookup, domain: str) -> Finding:
    f = Finding("ns", CAT, "Nameserver redundancy", FAIL, "medium", 2,
                owner_fix="Make sure your domain has at least two DNS servers so it stays online if one fails.",
                tech_fix="Configure at least two authoritative nameservers, ideally on separate networks.")
    try:
        ns = r.query(domain, "NS")
    except DnsError as e:
        f.status, f.detail = ERROR, str(e)
        return f
    f.data = {"ns": ns}
    if len(ns) >= 2:
        f.status, f.detail, f.owner_fix, f.tech_fix = PASS, f"{len(ns)} nameservers: {', '.join(sorted(ns))}", "", ""
    elif ns:
        f.status, f.detail = WARN, f"Only one nameserver: {ns[0]}"
    else:
        f.detail = "No NS records found."
    return f


def zone_apex(r: DnsLookup, domain: str) -> str | None:
    """The name of the DNS zone that holds `domain`: the nearest name, walking up, that has an SOA record.

    DNSSEC is switched on per zone (a DS record at the zone's parent), so a subdomain such as
    shop.example.ca that lives inside the example.ca zone has no DS of its own. Names with a CNAME
    are never a zone apex. Returns None if no SOA is found below the top-level domain.
    Raises DnsError if a lookup fails.
    """
    for name in caa_lookup_names(domain):  # the name, then each parent, stopping before the TLD
        # The CNAME check only runs when an SOA came back: a resolver follows a CNAME, so the SOA
        # may belong to the CNAME's target rather than to this name.
        if r.query(name, "SOA") and not r.query(name, "CNAME"):
            return name
    return None


def check_dnssec(r: DnsLookup, domain: str) -> Finding:
    f = Finding("dnssec", CAT, "DNSSEC", WARN, "low", 1,
                owner_fix="Ask your domain registrar to enable DNSSEC, which stops attackers forging your DNS answers.",
                tech_fix="Enable DNSSEC signing at your DNS host and publish the DS record at the registrar (Cloudflare: DNS → Settings → DNSSEC).")
    try:
        zone = zone_apex(r, domain) or domain
        ds = r.query(zone, "DS")
    except DnsError as e:
        f.status, f.detail = ERROR, str(e)
        return f
    if zone != domain:
        f.data = {"zone": zone}
    if ds:
        f.status, f.detail, f.owner_fix, f.tech_fix = PASS, "DS record published at the parent zone.", "", ""
        if zone != domain:
            f.detail = f"{domain} is in the {zone} zone, which has a DS record published at its parent zone."
    else:
        f.detail = "No DS record — DNSSEC is not enabled."
        if zone != domain:
            f.detail = f"No DS record for {zone} (the zone {domain} is in) — DNSSEC is not enabled."
    return f


def caa_lookup_names(domain: str) -> list[str]:
    """Names a CA checks for CAA, in order (RFC 8659 section 3): the name itself, then each parent.

    Stops before the top-level domain, which never carries CAA for a customer.
    """
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def check_caa(r: DnsLookup, domain: str) -> Finding:
    f = Finding("caa", CAT, "CAA certificate restriction", WARN, "low", 1,
                owner_fix="Lock down which companies are allowed to issue website certificates for your domain.",
                tech_fix=f'Add CAA records, e.g. {domain} CAA 0 issue "letsencrypt.org" (list every CA you use).')
    # A CA uses the first CAA record set it finds walking up from the name, so a
    # subdomain with no CAA of its own is covered by its parent domain's records.
    caa, found_at = [], None
    for name in caa_lookup_names(domain):
        try:
            caa = r.query(name, "CAA")
        except DnsError as e:
            f.status, f.detail = ERROR, str(e)
            return f
        if caa:
            found_at = name
            break
    if caa:
        f.status, f.owner_fix, f.tech_fix = PASS, "", ""
        f.detail = "CAA: " + "; ".join(caa)
        f.data = {"caa": caa}
        if found_at != domain:
            f.detail = f"CAA (set on {found_at}, which covers {domain}): " + "; ".join(caa)
            f.data["caa_from"] = found_at
    else:
        f.detail = "No CAA records — any certificate authority may issue certificates for this domain."
    return f


def parse_rdap(data: dict) -> dict:
    out = {}
    for ev in data.get("events", []) or []:
        action, date = ev.get("eventAction"), ev.get("eventDate")
        if action in ("expiration", "registration") and date:
            try:
                out[action] = datetime.fromisoformat(date.replace("Z", "+00:00"))
            except ValueError:
                pass
    for ent in data.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    out["registrar"] = item[3]
    return out


def check_expiry(domain: str, client: httpx.Client, now: datetime | None = None) -> Finding:
    now = now or datetime.now(timezone.utc)
    f = Finding("domain_expiry", CAT, "Domain registration expiry", INFO, "critical", 3,
                owner_fix="Renew your domain and turn on auto-renew — if it lapses, your website and email stop working.",
                tech_fix="Enable auto-renew at the registrar and keep billing details current.")
    try:
        resp = client.get(RDAP_URL.format(domain), headers={"Accept": "application/rdap+json"}, timeout=12,
                          follow_redirects=True)
        if resp.status_code != 200:
            f.detail = f"Registration data unavailable (RDAP HTTP {resp.status_code})."
            f.owner_fix = f.tech_fix = ""
            return f
        info = parse_rdap(resp.json())
    except (httpx.HTTPError, ValueError) as e:
        f.status, f.detail, f.owner_fix, f.tech_fix = ERROR, f"RDAP lookup failed: {e.__class__.__name__}", "", ""
        return f
    exp = info.get("expiration")
    f.data = {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in info.items()}
    if not exp:
        f.detail = "Registry did not publish an expiry date."
        f.owner_fix = f.tech_fix = ""
        return f
    days = (exp - now).days
    f.data["days_left"] = days
    if days < 0:
        f.status, f.detail = FAIL, f"Domain registration expired {-days} days ago."
    elif days < 30:
        f.status, f.detail = FAIL, f"Domain expires in {days} days ({exp.date()})."
    elif days < 60:
        f.status, f.severity, f.detail = WARN, "high", f"Domain expires in {days} days ({exp.date()})."
    else:
        f.status, f.detail, f.owner_fix, f.tech_fix = PASS, f"Registered until {exp.date()} ({days} days).", "", ""
    if info.get("registrar"):
        f.detail += f" Registrar: {info['registrar']}."
    return f


def run(r: DnsLookup, domain: str, client: httpx.Client) -> list[Finding]:
    return [check_ns(r, domain), check_dnssec(r, domain), check_caa(r, domain), check_expiry(domain, client)]
