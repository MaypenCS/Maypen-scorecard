# Maypen Scorecard — scoring rubric

This document describes exactly how the Scorecard turns a domain scan into an A–F grade, as implemented on `main` (scanner v0.3.0). The source of truth is the code; if this file and the code ever disagree, the code wins and this file needs updating.

Relevant files: `scorecard/models.py` (categories and weights), `scorecard/scoring.py` (maths and grade), `scorecard/checks/*.py` (each check), `scorecard/engine.py` (which checks run), `app/main.py` and `app/store.py` (caching, rate limits, retention).

---

## 1. How the maths works

Every check produces a **finding** with:

| Field | Meaning |
|---|---|
| `status` | `pass`, `warn`, `fail`, `info` or `error` |
| `weight` | how much it counts **inside its category** (0 = never scored) |
| `severity` | `critical`, `high`, `medium` or `low` (used for the cap and fix order, not for points) |

**Points per finding:** `pass = 1.0`, `warn = 0.5`, `fail = 0.0`. Findings with status `info` or `error`, or with weight 0, are **left out of the maths entirely**.

**Category score** (0–100) = Σ(weight × points) ÷ Σ(weight) × 100, over the scored findings in that category. A category with no scored findings gets no score and is left out.

**Overall score** = weighted average of the category scores, using these category weights, re-normalised over the categories that have a score:

| Category | Key | Weight |
|---|---|---|
| Email security | `email` | 35 |
| Website & TLS | `web` | 35 |
| DNS & domain | `dns` | 20 |
| Public exposure | `exposure` | 10 |

The overall score is rounded to a whole number.

**Critical cap:** if any finding has `status = fail` **and** `severity = critical`, the overall score is capped at **69** (a D). The IDs of the findings that caused the cap are returned in `capped_by`. Category scores are not capped.

**Grade bands** (same bands for category grades and the overall grade):

| Score | Grade |
|---|---|
| 90–100 | A |
| 80–89 | B |
| 70–79 | C |
| 60–69 | D |
| 0–59 | F |

**Fix list order:** every `fail` or `warn` finding that has a fix text goes into the remediation plan, sorted by fail before warn, then severity (critical → low), then higher weight first.

### Worked example

Email 80, Website 70, DNS 100, Exposure 50 → (80×35 + 70×35 + 100×20 + 50×10) ÷ 100 = 77.5 → **78, grade C**. If that same domain's certificate had expired (critical fail), the result would be capped at **69, grade D**.

If the domain has no website at all, the Website category has no scored findings, so the overall score is (Email×35 + DNS×20 + Exposure×10) ÷ 65.

---

## 2. Every check

`W` = weight inside the category. `Sev` = severity when not passing.

### Email security (35%) — `scorecard/checks/mail.py`

DNS lookups only. DKIM, MTA-STS and TLS-RPT run only if the domain has real MX records (not a null MX `0 .`). If the MX lookup itself fails (timeout, SERVFAIL or REFUSED), `mx` becomes `error` and the other email checks run as if the domain receives email, so a failed lookup never softens a missing SPF or skips checks.

| ID | Check | W | Pass | Warn | Fail | Sev |
|---|---|---|---|---|---|---|
| `mx` | Mail servers listed | 0 | — (info only) | — | — | — |
| `spf` | SPF record | 3 | Exactly one `v=spf1` record ending in `-all` or `~all`, ≤10 DNS lookups (counted recursively through `include:`/`redirect=`); or a record that delegates with `redirect=` | No SPF **and** no MX (should publish `v=spf1 -all`) → medium; or record ending in `?all` or with no `all` and no `redirect` → medium | No SPF while MX exists; more than one SPF record; more than 10 lookups; `+all` (**critical**) | high (critical for `+all`) |
| `dmarc` | DMARC policy at `_dmarc.<domain>`; if a subdomain has none, the nearest parent's record applies, using its `sp=` (or `p=` when `sp=` is absent), as receivers do (RFC 7489 §6.6.3) | 4 | `p=reject` (any `pct`), or `p=quarantine` with `pct` 100 or absent | `p=quarantine` with `pct` < 100; `p=none` | No record; more than one record; missing or invalid `p=` | high (medium for warns) |
| `dmarc_rua` | DMARC aggregate reports | 1 | `rua=` present | No `rua=` | — | low |
| `dkim` | DKIM key on common selectors | 2 | A key (TXT with `p=`) or CNAME found on any of 19 common selectors (`google`, `selector1`, `s1-ionos`, …) | — | — (not found = **info, not scored**; every lookup failed = **error, not scored**) | medium |
| `mta_sts` | `_mta-sts` TXT record (`v=STSv1`) | 1 | Published | Not published | — | low |
| `tls_rpt` | `_smtp._tls` TXT record (`v=TLSRPTv1`) | 1 | Published | Not published | — | low |

`dmarc_rua` only appears when a single valid-looking DMARC record exists. The MTA-STS check looks for the DNS record only; it doesn't fetch or validate the policy file.

### Website & TLS (35%) — `scorecard/checks/tls.py`, `scorecard/checks/web.py`

Runs for the apex and `www` hosts that resolve **only** to public IP addresses. The TLS connection goes to the already-vetted IP with the hostname as SNI.

| ID | Check | W | Pass | Warn | Fail | Sev |
|---|---|---|---|---|---|---|
| `tls_apex`, `tls_www` | HTTPS certificate per host | 4 each | Trusted certificate with ≥ 21 days left, negotiated TLS 1.2+ | Nothing reachable on port 443 (medium); valid but 7–20 days left (medium) | Expired (**critical**); valid but < 7 days left (**critical**); self-signed or otherwise untrusted (high); negotiated TLS 1.0/1.1/SSLv3 | high unless noted |
| `tls_apex` (no address) | Apex has no public A/AAAA | 0 | — (info only) | — | — | — |
| `legacy_tls` | Server accepts TLS 1.0/1.1 (tested once, on the first host with working HTTPS) | 2 | Server refuses TLS 1.0/1.1 | Server accepts TLS 1.0/1.1 | — | medium |
| | | | If the scanner's own OpenSSL can't speak TLS 1.0/1.1, result is **info, weight 0** | | | |
| `pq_kex` | Post-quantum key exchange (tested once, on the first host with working HTTPS) | 0 | — (always **info, never scored**) | — | — | — |
| | | | One ordinary TLS 1.3 ClientHello offering the hybrid group `X25519MLKEM768` (with classical x25519 / P-256 / P-384 fallbacks), closed after the server's first reply. Reports the group the server picks, the TLS version, and the certificate's signature algorithm and key (from the certificate the normal TLS check already fetched). If the probe fails, it is still **info, weight 0** | | | |
| `https_redirect` | `http://<host>/` ends up on `https://` (redirects followed only inside the domain and `www`) | 3 | Redirect chain ends on an `https://` URL | — | Served over plain HTTP without redirect | high |
| | | | Port 80 unreachable → **info, weight 0** | | | |
| `hsts` | `Strict-Transport-Security` on the homepage | 2 | `max-age` ≥ 15,552,000 s (6 months) | Missing, or shorter `max-age` | — | medium |
| `csp` | `Content-Security-Policy` present | 1 | Present (any value) | Missing | — | low |
| `clickjacking` | `X-Frame-Options` or CSP `frame-ancestors` | 1 | Either present | Neither | — | low |
| `nosniff` | `X-Content-Type-Options: nosniff` | 1 | Present | Missing | — | low |
| `referrer` | `Referrer-Policy` present | 1 | Present | Missing | — | low |
| `version_leak` | Version numbers in `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator` | 1 | No `digits.digits` pattern in those headers | Version numbers shown | — | low |
| `iis_aspnet` | Microsoft IIS / classic ASP.NET signs on the homepage response already fetched (no extra request): `Server: Microsoft-IIS`, `X-Powered-By: ASP.NET`, `X-AspNet-Version`, `X-AspNetMvc-Version`, ASP.NET cookies, `__VIEWSTATE` / `__EVENTVALIDATION`, `WebResource.axd` / `ScriptResource.axd`, `.aspx` links. Flags exposure to NemesIIS (CVE-2026-142748); patch status can't be seen from outside, so never **fail** | 2 / 1 | — | Classic ASP.NET signs → **warn, high, weight 2**. IIS only → **warn, medium, weight 1** | — | high |
| | | | No IIS signs, or `Server: Kestrel` (ASP.NET Core, not affected) → **info, weight 0** (absence earns no points: a CDN can hide the server) | | | |
| `security_txt` | `/.well-known/security.txt` per RFC 9116 | 1 | HTTP 200, served as `text/plain`, a `Contact:` field and exactly one valid `Expires:` date still in the future | Missing; not plain text (e.g. the homepage served for every path); no `Contact:`; `Expires:` missing, invalid, repeated or past | — | low |

The "primary" host for the redirect and header checks is the first of apex/`www` with working HTTPS (or the apex if neither works). **If the primary host has no working HTTPS, only the redirect check runs** — the header and `security.txt` checks are skipped, not failed.

### DNS & domain (20%) — `scorecard/checks/dns_domain.py`

| ID | Check | W | Pass | Warn | Fail | Sev |
|---|---|---|---|---|---|---|
| `ns` | Nameserver count | 2 | 2 or more NS records | Exactly 1 | None | medium |
| `dnssec` | DS record for the zone the name is in (the nearest name, walking up, with an SOA record), published at its parent zone. A subdomain inside a signed zone counts as signed | 1 | DS present | No DS | — | low |
| `caa` | CAA records on the name, or else on the nearest parent domain that has them (the way a CA looks them up, RFC 8659 §3) | 1 | Any CAA record on the name or a parent | None on the name or any parent | — | low |
| `domain_expiry` | Registration expiry via RDAP (`rdap.org`) | 3 | ≥ 60 days left | 30–59 days left (high) | < 30 days left or already expired (**critical**) | critical |
| | | | RDAP unavailable or no expiry published → **info, not scored** | | | |

### Public exposure (10%) — `scorecard/checks/exposure.py`

| ID | Check | W | Pass | Warn | Fail | Sev |
|---|---|---|---|---|---|---|
| `ct_subdomains` | Hostnames in Certificate Transparency logs (crt.sh, falling back to Cert Spotter); non-expired certificates only | 3 | No hostname (other than apex/`www`) matches the risky-name list | One or more hostnames contain a risky label: dev, staging, test, qa, uat, beta, old, legacy, backup, admin, panel, cpanel, plesk, portal, vpn, remote, rdp, citrix, jenkins, gitlab, git, jira, confluence, grafana, kibana, phpmyadmin, db, sql, mysql, internal, intranet, ftp, sftp, owa, exchange, rdweb, rdgateway, rdgw, wsus, sharepoint (and close variants). IIS-based portal names (Outlook web, Remote Desktop, WSUS, SharePoint, Citrix) are also listed in `data.ms_portals` with a NemesIIS patch reminder | — | medium |
| | | | Both CT sources unavailable → **error, weight 0** | | | |

The subdomains themselves are never contacted.

### Errors

If a check raises an exception, or a DNS lookup times out or the DNS server reports a failure (SERVFAIL or REFUSED from every server), the finding becomes `status = error`. A server failure is never read as "no record". For SPF, if the lookup for an `include:` or `redirect=` target fails, the lookup count is only a lower bound, so a record that would otherwise pass becomes `error`. A record that already fails (more than 10 lookups, or `+all`) or warns (`?all`) keeps that result. For DKIM, if every selector lookup fails, `dkim` is `error` ("couldn't check") instead of "no key found"; if only some fail and no key is found, it stays `info` and names the selectors that couldn't be checked. Errors are shown in the report but **do not count toward the score**.

---

## 3. What the scan contacts

| Target | What happens |
|---|---|
| DNS (the server's configured resolver) | MX, TXT, CNAME, NS, DS, CAA, A, AAAA lookups |
| The domain's web server (apex and `www`) | One TLS handshake per host, one TLS 1.0/1.1 handshake attempt, one TLS 1.3 handshake offering the post-quantum group `X25519MLKEM768` (closed after the server's first reply; on the first host with working HTTPS), a GET of `http://` and `https://` homepage and `/.well-known/security.txt`. User-Agent: `MaypenScorecard/0.1 (+https://maypencs.net/scorecard; passive security check)` |
| `rdap.org` | Registration data lookup (the domain name is sent) |
| `crt.sh`, then `api.certspotter.com` if needed | Certificate Transparency search (the domain name is sent) |

There is no port scanning, no login attempts, no vulnerability probing, and no requests to subdomains. Hosts that resolve to any private, loopback, link-local or reserved address are never contacted.

## 4. Data kept by the web app

| Data | Where | How long |
|---|---|---|
| Scan result (domain, time, full findings, score) | SQLite `scans` table | Deleted when older than `SCORECARD_RETENTION_D` (default 30 days): purged at startup and then at most hourly as new scans are saved, and a scan past that age can't be fetched even before the purge removes it (R1, fixed) |
| Who asked | Same row: a salted SHA-256 hash of the client IP (32 hex chars). The raw IP isn't stored. | Same as the scan |
| Usage counters | `events` table: time, kind (visit/scan/cached/pdf), traffic source label, grade. No IP, no domain. | 400 days (purged with the scans, at startup and then at most hourly) |

A scan of the same domain within 60 minutes (`SCORECARD_CACHE_MIN`) returns the cached result to anyone who asks. Rate limit: 5 new scans per hashed IP per hour, 3 concurrent scans server-wide. A stored result can be fetched by anyone who has its 32-character random ID.

## 5. Limitations

- **Point-in-time, outside-in.** The Scorecard sees what anyone on the internet can see at the moment of the scan. It can't see internal networks, endpoints, accounts, MFA, backups, patch levels or staff behaviour.
- **Not a penetration test** and not a guarantee. A good grade means the public-facing basics checked here are in place, nothing more.
- **DKIM** is only found if it uses one of 19 common selectors. A missing DKIM key is reported as info and doesn't lower the grade.
- **Only apex and `www`** are checked for TLS and headers. Other subdomains are only listed from certificate logs, never tested.
- **Headers are read from the homepage only.**
- **Risky-subdomain detection is name-based.** A flagged name may be perfectly safe; an unflagged one may not be.
- **Third-party data** (RDAP, crt.sh, Cert Spotter) can be slow, incomplete or unavailable; those checks then drop out of the score.
- **Post-quantum TLS is reported, not graded.** The `pq_kex` finding (on `main` since v0.3.0) is **info with weight 0**, so it never changes a grade. It is tested on one host only.

---

## 6. Recommendations (not implemented — for review)

These are observations from reading the code. Nothing here has been changed.

### Inconsistencies in the current scoring or data handling

- **R1. 30-day retention only runs at startup.** *Fixed after v0.3.0: hourly purge on save, and `Store.get()` filters by age.* `store.purge()` is called once when `app/main.py` is imported. A server that runs for months keeps scans longer than 30 days, while the 404 message and README say "kept for 30 days". Suggest purging on a timer (or on each save), and filtering by age in `Store.get()`.
- **R2. Errors silently improve the grade.** `error` findings are dropped from the maths, and a category with only errors is dropped and the other weights re-normalised. A domain whose DNS times out can grade higher than one that answered. Suggest marking the scan "incomplete" and withholding or flagging the grade when a weighted check errors.
- **R3. No HTTPS at all only costs half marks.** A host with no HTTPS gets `warn` (0.5 × weight 4), and the header checks are skipped instead of failed. Suggest `fail` when the host serves a site over plain HTTP.
- **R4. Untrusted certificates don't trigger the cap.** Expired and < 7-day certificates are critical (cap to D); self-signed or otherwise untrusted certificates are only high, even though visitors see the same browser warning. Suggest making them critical.
- **R5. DMARC `pct` treated unevenly.** `p=quarantine; pct=50` warns, `p=reject; pct=50` passes. The subdomain policy `sp=` isn't checked.
- **R6. DKIM is bonus-only.** Found = pass (weight 2); not found = info (unscored). Domains with DKIM on a common selector score higher than identical domains on a custom selector. Acceptable given the selector guessing, but it should be stated in the report.
- **R7. Exposure category is a single check,** so it can only be 100 or 50. Adding more exposure checks (below) would make the 10% weight more meaningful.
- **R8. "Passive" wording.** The TLS 1.0/1.1 probe and the post-quantum probe (`pq_kex`, v0.3.0) are ordinary handshakes, not just reads of public records. They're harmless, but "non-intrusive" is more accurate than "passive only" in the README and UI.
- **R9. Default salt.** `SCORECARD_SALT` defaults to `change-me`. Suggest refusing to start without it set (production value not checked by this review).
- **R10. Shared cache returns the same scan ID** to anyone scanning that domain within the hour, so they can open that stored result and PDF. Low risk (the data is public), but worth noting in the privacy text.
- **R11. Certificate early warning** starts at 21 days. Many businesses renew manually; a warn at 30 days would give more notice.

### Items from the 30-day plan that are missing

| Plan item | Status in code | Suggestion |
|---|---|---|
| HSTS | **Present** (`hsts`, weight 2, warn only) | Consider `fail` when HTTPS works but HSTS is missing, and noting `includeSubDomains` |
| Security headers | **Present** (CSP, clickjacking, nosniff, Referrer-Policy, version leak) | Consider `Permissions-Policy` and cookie `Secure`/`HttpOnly` flags |
| Certificate expiry | **Present** (inside `tls_apex`/`tls_www`) | See R11 |
| Exposed backup/config files (`/.env`, `/.git/HEAD`, `backup.zip`, `wp-config.php.bak`) | **Missing** | A small fixed list of GETs on apex/`www`, scored as critical fail if a file is served. This goes beyond "public records", so it needs a policy decision first. TraceFind's Domain tab already has an "exposed files and admin pages" check that only runs after DNS/file ownership proof (`backend/tracefind/domain/`); that ownership-gated model could be ported here |
| Risky / dangling subdomains | **Risky names: present** (name-only). **Dangling: missing** | Resolve CT hostnames' CNAMEs and flag those pointing at unclaimed cloud services (DNS-only, no requests to the hosts) |
| Brand impersonation / lookalike domains | **Missing** | Generate typo/homoglyph permutations and check which resolve or have MX (DNS-only). Informational at first |
| Post-quantum TLS | **Present** on `main` since v0.3.0 (`pq_kex`, info, weight 0) | Keep weight 0 until browser/server support is widespread |
| Mail server TLS (STARTTLS on MX) | **Missing** | Optional; requires connecting to the MX on port 25 |
