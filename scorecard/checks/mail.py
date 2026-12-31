"""Email authentication checks: MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT."""
from __future__ import annotations

from ..models import Finding, PASS, WARN, FAIL, INFO, ERROR
from ..net import DnsLookup, DnsError

CAT = "email"
DKIM_SELECTORS = ["s1-ionos", "s2-ionos", "google", "selector1", "selector2", "default", "k1", "k2", "s1", "s2",
                  "dkim", "mail", "smtp", "mxvault", "ionos", "zoho", "protonmail", "fm1", "everlytickey1"]


def _txt(r: DnsLookup, name: str) -> list[str]:
    return r.query(name, "TXT")


# ---------------- SPF ----------------

def parse_spf(record: str) -> dict:
    terms = record.split()[1:]
    all_q = None
    includes, lookups = [], 0
    redirect = None
    for t in terms:
        tl = t.lower()
        bare = tl.lstrip("+-~?")
        if bare == "all":
            all_q = tl[0] if tl[0] in "+-~?" else "+"
        if bare.startswith("include:"):
            includes.append(bare.split(":", 1)[1])
        if bare.startswith("redirect="):
            redirect = bare.split("=", 1)[1]
        mech = bare.split(":", 1)[0].split("/", 1)[0]
        if bare.startswith("redirect=") or mech in ("include", "a", "mx", "ptr", "exists"):
            lookups += 1
    return {"all": all_q, "includes": includes, "redirect": redirect, "lookups": lookups}


def count_spf_lookups(r: DnsLookup, domain: str, depth: int = 0, seen: set | None = None,
                      failed: list | None = None) -> int:
    """Recursively count DNS-querying mechanisms (RFC 7208 limit is 10).

    If a lookup fails (timeout, SERVFAIL), that name's own lookups can't be counted,
    so the total is only a lower bound. Pass a list as ``failed`` to collect those names.
    """
    seen = seen if seen is not None else set()
    if depth > 10 or domain in seen:
        return 0
    seen.add(domain)
    try:
        recs = [t for t in _txt(r, domain) if t.lower().startswith("v=spf1")]
    except DnsError:
        if failed is not None:
            failed.append(domain)
        return 0
    if not recs:
        return 0
    p = parse_spf(recs[0])
    total = p["lookups"]
    for inc in p["includes"] + ([p["redirect"]] if p["redirect"] else []):
        total += count_spf_lookups(r, inc, depth + 1, seen, failed)
    return total


def check_spf(r: DnsLookup, domain: str, has_mx: bool) -> Finding:
    f = Finding("spf", CAT, "SPF sender policy", FAIL, "high", 3,
                owner_fix="Publish a list of the services allowed to send email as your business, so others can't pretend to be you.",
                tech_fix=f'Add a TXT record on {domain}: "v=spf1 include:<your-mail-provider> -all" (or "v=spf1 -all" if the domain never sends mail).')
    try:
        recs = [t for t in _txt(r, domain) if t.lower().startswith("v=spf1")]
    except DnsError as e:
        f.status, f.detail = ERROR, str(e)
        return f
    if not recs:
        f.detail = "No SPF record found."
        if not has_mx:
            f.status, f.severity = WARN, "medium"
            f.detail += " Domain has no MX, so it should publish 'v=spf1 -all' to block spoofing."
        return f
    if len(recs) > 1:
        f.detail = f"{len(recs)} SPF records found — receivers treat this as a permanent error."
        f.tech_fix = "Merge all SPF TXT records into a single v=spf1 record."
        return f
    rec = recs[0]
    p = parse_spf(rec)
    failed: list[str] = []
    lookups = count_spf_lookups(r, domain, failed=failed)
    f.data = {"record": rec, "lookups": lookups, "all": p["all"]}
    if failed:
        f.data["unresolved"] = failed
    if p["all"] == "+":
        f.status, f.severity = FAIL, "critical"
        f.detail = f"SPF ends in '+all' — this authorises the entire internet to send as {domain}."
        f.tech_fix = "Change '+all' to '-all' (or '~all' while testing)."
    elif lookups > 10:
        f.status = FAIL
        f.detail = f"SPF needs {lookups} DNS lookups (limit is 10); receivers will reject it as an error."
        f.tech_fix = "Remove unused include: entries or flatten the record to get under 10 lookups."
    elif p["all"] in ("-", "~"):
        f.status = PASS
        f.detail = f"Valid SPF with '{p['all']}all' ({lookups} lookups): {rec}"
        f.owner_fix = f.tech_fix = ""
    elif p["all"] == "?" or (p["all"] is None and not p["redirect"]):
        f.status, f.severity = WARN, "medium"
        f.detail = f"SPF has no enforcing 'all' rule ({p['all'] or 'missing'}): {rec}"
        f.tech_fix = "End the SPF record with '-all' (or '~all')."
    else:
        f.status = PASS
        f.detail = f"SPF delegates via redirect ({lookups} lookups): {rec}"
        f.owner_fix = f.tech_fix = ""
    if failed and f.status == PASS:
        # The count is only a lower bound, so we can't say the record is within the limit.
        f.status = ERROR
        f.detail = (f"Couldn't finish counting SPF lookups (limit is 10): the DNS lookup failed for "
                    f"{', '.join(failed)}. Counted at least {lookups}. Record: {rec}")
        f.tech_fix = f"Run the scan again later. If it fails again, check that {', '.join(failed)} publishes a valid SPF record."
    return f


# ---------------- DMARC ----------------

def parse_tags(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def dmarc_lookup_names(domain: str) -> list[str]:
    """Names whose _dmarc record can apply to this domain, in order: the name itself, then each parent.

    A receiver that finds no DMARC record for a subdomain uses the policy of the
    domain above it (RFC 7489 section 6.6.3; DMARCbis does the same by walking up the
    DNS tree). Stops before the top-level domain.
    """
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def _is_dmarc(t: str) -> bool:
    return t.lower().replace(" ", "").startswith("v=dmarc1")


def check_dmarc(r: DnsLookup, domain: str) -> list[Finding]:
    f = Finding("dmarc", CAT, "DMARC anti-spoofing policy", FAIL, "high", 4,
                owner_fix="Turn on DMARC so email providers reject messages that fake your business's address.",
                tech_fix=f'Add TXT at _dmarc.{domain}: "v=DMARC1; p=none; rua=mailto:dmarc@{domain}", review reports, then move to p=quarantine and p=reject.')
    rua = Finding("dmarc_rua", CAT, "DMARC reporting", INFO, "low", 1)
    recs, found_at = [], None
    for name in dmarc_lookup_names(domain):
        try:
            recs = [t for t in _txt(r, f"_dmarc.{name}") if _is_dmarc(t)]
        except DnsError as e:
            f.status, f.detail = ERROR, str(e)
            return [f]
        if recs:
            found_at = name
            break
    if not recs:
        f.detail = "No DMARC record — anyone can send email that appears to come from this domain."
        return [f]
    inherited = found_at != domain
    where = f"_dmarc.{found_at}"
    if len(recs) > 1:
        f.detail = "Multiple DMARC records — receivers ignore DMARC entirely in this case."
        if inherited:
            f.detail = f"Multiple DMARC records at {where} (which covers {domain}) — receivers ignore DMARC entirely in this case."
        f.tech_fix = f"Keep exactly one TXT record at {where}."
        return [f]
    tags = parse_tags(recs[0])
    # A parent domain's record applies to its subdomains through sp=, or p= when sp= is absent.
    tag = "sp" if inherited and "sp" in tags else "p"
    pol = tags.get(tag, "").lower()
    pct = tags.get("pct", "100")
    f.data = {"record": recs[0], "policy": pol, "pct": pct}
    via = ""
    if inherited:
        f.data.update({"dmarc_from": found_at, "policy_tag": tag})
        via = f" (from {where}, which covers {domain})"
    if pol == "reject" or (pol == "quarantine" and pct == "100"):
        f.status, f.detail = PASS, f"Enforcing policy {tag}={pol}{via}: {recs[0]}"
        f.owner_fix = f.tech_fix = ""
    elif pol == "quarantine":
        f.status, f.severity = WARN, "medium"
        f.detail = f"{tag}=quarantine{via} but only applied to {pct}% of mail."
        f.tech_fix = "Raise pct to 100, then move to p=reject."
    elif pol == "none":
        f.status, f.severity = WARN, "medium"
        f.detail = f"{tag}=none{via} — monitoring only; spoofed mail is still delivered."
        f.owner_fix = "Your anti-spoofing policy is in watch-only mode. Switch it to block mode once reports look clean."
        f.tech_fix = f"After reviewing aggregate reports, change {tag}=none to {tag}=quarantine, then {tag}=reject."
    else:
        f.detail = f"DMARC record{via} has an invalid or missing {tag}= tag: {recs[0]}"
        f.tech_fix = f"Set {tag}=none, {tag}=quarantine or {tag}=reject."
    if inherited and f.tech_fix:
        f.tech_fix += f" Change it in the record at {where}, or publish a record at _dmarc.{domain}."
    if tags.get("rua"):
        rua.status, rua.detail = PASS, f"Aggregate reports go to {tags['rua']}"
    else:
        rua.status, rua.severity = WARN, "low"
        rua.detail = "No rua= address, so nobody receives reports about who is sending as this domain."
        rua.tech_fix = f"Add rua=mailto:dmarc@{found_at} (or a DMARC report service) to the DMARC record at {where}."
        rua.owner_fix = "Get monthly reports showing who is sending email using your name."
    return [f, rua]


# ---------------- DKIM / MTA-STS / TLS-RPT ----------------

def check_dkim(r: DnsLookup, domain: str) -> Finding:
    found, failed = [], []
    for sel in DKIM_SELECTORS:
        name = f"{sel}._domainkey.{domain}"
        try:
            txt = _txt(r, name)
            cname = r.query(name, "CNAME") if not txt else []
        except DnsError:
            failed.append(sel)
            continue
        if any("p=" in t for t in txt) or cname:
            found.append(sel)
    f = Finding("dkim", CAT, "DKIM email signing", INFO, "medium", 2)
    if found:
        f.status, f.detail = PASS, f"DKIM key(s) found for selector(s): {', '.join(found)}"
    elif failed and len(failed) == len(DKIM_SELECTORS):
        # Not one lookup answered: we learned nothing, so don't say "no key found".
        f.status = ERROR
        f.detail = (f"Couldn't check DKIM: the DNS lookups failed for all {len(failed)} common selectors. "
                    "Run the scan again later.")
        f.tech_fix = "Run the scan again later. If it fails again, check that the domain's DNS servers answer."
    else:
        f.detail = ("No DKIM key found on common selectors. DKIM may still be set up under a custom selector — "
                    "confirm in your email provider's admin console.")
        f.tech_fix = "Enable DKIM signing in your mail provider and publish its selector record."
        f.owner_fix = "Ask your IT provider to confirm email signing (DKIM) is turned on."
        if failed:
            f.detail += (f" The DNS lookup failed for {len(failed)} of {len(DKIM_SELECTORS)} selectors "
                         f"({', '.join(failed)}), so this list may be incomplete.")
    f.data = {"selectors": found}
    if failed:
        f.data["unresolved"] = failed
    return f


def check_mta_sts(r: DnsLookup, domain: str) -> list[Finding]:
    out = []
    for fid, name, title, fix in (
        ("mta_sts", f"_mta-sts.{domain}", "MTA-STS (encrypted mail delivery)",
         "Publish _mta-sts TXT and a policy at https://mta-sts.<domain>/.well-known/mta-sts.txt."),
        ("tls_rpt", f"_smtp._tls.{domain}", "TLS-RPT (mail encryption reports)",
         f'Add TXT at _smtp._tls.{domain}: "v=TLSRPTv1; rua=mailto:tlsrpt@{domain}".'),
    ):
        f = Finding(fid, CAT, title, WARN, "low", 1, tech_fix=fix)
        try:
            txt = _txt(r, name)
        except DnsError as e:
            f.status, f.detail = ERROR, str(e)
            out.append(f)
            continue
        if any(t.lower().startswith(("v=stsv1", "v=tlsrptv1")) for t in txt):
            f.status, f.detail, f.tech_fix = PASS, f"Published: {txt[0]}", ""
        else:
            f.detail = "Not published (recommended hardening, not critical)."
        out.append(f)
    return out


def run(r: DnsLookup, domain: str) -> list[Finding]:
    try:
        mx = r.query(domain, "MX")
    except DnsError as e:
        # We couldn't learn whether the domain receives mail. Never report that as
        # "no MX": that would skip DKIM/MTA-STS/TLS-RPT and soften a missing SPF to a
        # warning, which can raise the grade. Assume it may receive mail instead.
        mxf = Finding("mx", CAT, "Mail servers (MX)", ERROR, "low", 0,
                      detail=f"Couldn't check mail servers: {e}. The other email checks were run as if "
                             "the domain receives email.",
                      data={"mx": None})
        has_mx = True
    else:
        has_mx = bool(mx) and not all(m.strip().endswith(" .") or m.strip() == "0 ." for m in mx)
        mxf = Finding("mx", CAT, "Mail servers (MX)", INFO, "low", 0,
                      detail=("MX: " + ", ".join(sorted(mx))) if mx else "No MX records — domain does not receive email.",
                      data={"mx": mx})
    findings = [mxf, check_spf(r, domain, has_mx)]
    findings += check_dmarc(r, domain)
    if has_mx:
        findings.append(check_dkim(r, domain))
        findings += check_mta_sts(r, domain)
    return findings
