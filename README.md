# Maypen Scorecard

**A free, passive security scorecard for small businesses.** Enter a domain and get an A–F grade, a plain-English fix list and a PDF report covering email spoofing protection, website encryption, DNS health and public exposure.

Part of the [Maypen Cybersecurity](https://maypencs.net) arsenal · [@MaypenCS](https://github.com/MaypenCS)

> Passive only. Every check reads public information the same way a browser or mail server would: DNS records, the website's certificate and headers, registry data and Certificate Transparency logs. There's no port scanning, no login attempts and no exploitation. It is not a penetration test and doesn't guarantee against breaches.

## What it checks

| Category (weight) | Checks |
|---|---|
| **Email security** (35) | MX · SPF (syntax, `+all`, duplicate records, recursive 10-lookup limit) · DMARC policy, pct and `rua` reporting · DKIM on common selectors · MTA-STS · TLS-RPT |
| **Website & TLS** (35) | Certificate validity, trust, expiry and self-signed status for the apex and `www` · negotiated TLS version · TLS 1.0/1.1 acceptance · HTTP→HTTPS redirect · HSTS · CSP · clickjacking · nosniff · Referrer-Policy · Server/X-Powered-By version leaks · **Microsoft IIS / classic ASP.NET detection** (NemesIIS, CVE-2026-142748) · `security.txt` · **post-quantum key exchange** (informational, not graded: one ordinary TLS 1.3 ClientHello offering the hybrid `X25519MLKEM768` group; reports the group the server picks, the TLS version and the certificate signature algorithm) |
| **DNS & domain** (20) | Nameserver redundancy · DNSSEC (DS at parent) · CAA · registration expiry and registrar via RDAP |
| **Public exposure** (10) | Hostnames in Certificate Transparency logs (crt.sh), with admin/dev/VPN/backup-style names flagged, and Outlook web / Remote Desktop / WSUS / SharePoint portals called out for the NemesIIS patch |

**Scoring:** pass = 1, warn = 0.5, fail = 0, weighted within each category and then across categories. Any *critical* failure (expired certificate, SPF `+all`, domain about to lapse) caps the overall grade at D. Every FAIL and WARN carries an owner-friendly fix and a technical fix, sorted into a priority plan.

## Quick start

```bash
git clone https://github.com/MaypenCS/maypen-scorecard && cd maypen-scorecard
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# CLI
python -m scorecard example.ca --pdf example.pdf

# Web app on http://127.0.0.1:8090
SCORECARD_SALT=$(openssl rand -hex 16) uvicorn app.main:app --port 8090
```

Tests run fully offline because DNS and HTTP are mocked: `pip install pytest && pytest -q`

## API

| Method | Path | |
|---|---|---|
| `POST` | `/api/scan` | `{"domain": "example.ca", "refresh": false}` returns the full result with an `id`. Results are cached for an hour per domain. |
| `GET` | `/api/scan/{id}` | Stored result |
| `GET` | `/api/scan/{id}/report.pdf` | Owner summary plus technical checklist |
| `GET` | `/api/health` | Liveness |

## Safety built in

- **SSRF guard:** domains are normalized and validated. Internal TLDs and IP literals are rejected. A host with *any* private, loopback, link-local or reserved address is never contacted. TLS connects to the vetted IP with SNI. HTTP redirects are followed only within the scanned domain and its `www` host.
- **Abuse limits:** 5 new scans per IP per hour, at most 3 concurrent scans, and a 1-hour result cache.
- **Data minimization:** no emails or accounts are collected. Client IPs are stored only as salted hashes, and scans are auto-deleted after 30 days.
- **Consent prompt:** the UI requires users to confirm they own or manage the domain, or have permission.

## Configuration

| Env var | Default | |
|---|---|---|
| `SCORECARD_DB` | `scorecard.db` | SQLite path |
| `SCORECARD_SALT` | `change-me` | **Set this.** Secret for IP hashing |
| `SCORECARD_TRUST_PROXY` | off | `1` to use `CF-Connecting-IP` / `X-Forwarded-For`, only when behind Cloudflare or your own proxy |
| `SCORECARD_RATE_LIMIT` | `5` | New scans per IP per hour |
| `SCORECARD_CACHE_MIN` | `60` | Minutes to reuse a domain's result |
| `SCORECARD_RETENTION_D` | `30` | Days to keep scans |
| `SCORECARD_STATS_PASSWORD` | *(unset)* | Turns on the private `/stats` page (browser login, any username). Anonymous counts only: visits, scans, PDFs and traffic source (`utm_source` or referrer). No IPs or domains. |

## Deploying (Linux + Cloudflare)

First install below. To update a running install (backup, pull, restart, health check, rollback), follow [docs/DEPLOY.md](docs/DEPLOY.md).

```bash
sudo useradd -r -s /usr/sbin/nologin scorecard
sudo git clone https://github.com/MaypenCS/maypen-scorecard /opt/maypen-scorecard
cd /opt/maypen-scorecard && sudo python3 -m venv .venv && sudo .venv/bin/pip install -r requirements.txt
sudo mkdir data && sudo chown scorecard data
printf 'SCORECARD_DB=/opt/maypen-scorecard/data/scorecard.db\nSCORECARD_SALT=%s\nSCORECARD_TRUST_PROXY=1\n' "$(openssl rand -hex 16)" | sudo tee .env
sudo cp deploy/scorecard.service /etc/systemd/system/ && sudo systemctl enable --now scorecard
```

Then publish it as `scorecard.maypencs.net` through a Cloudflare Tunnel (`cloudflared`) pointing at `http://127.0.0.1:8090`. Set `SCORECARD_TRUST_PROXY=1` only when the app is reachable *exclusively* through the tunnel.

## PQC status job (Agent Command Center)

`python -m scorecard.pqc_status --out <dir>` scans maypencs.net, home-plate.cloud and maypen.ca
(passive: a few ordinary TLS handshakes to port 443, no port scans) and writes `<domain>.json` per
domain plus `index.json`:

```json
{"domain": "maypen.ca", "scanned_at": "2026-12-06T18:15:15Z", "tls_versions": ["TLSv1.3", "TLSv1.2"],
 "pq_hybrid": false, "cert_valid": true, "cert_expires": "2027-05-15T23:59:59Z",
 "status": "amber", "reasons": ["no hybrid post-quantum key exchange (X25519MLKEM768)"]}
```

| Status | When |
|---|---|
| red | TLS 1.1 or lower accepted, certificate invalid, or the scan failed |
| amber | no hybrid PQ key exchange (X25519MLKEM768), or the certificate expires in under 30 days |
| green | all checks pass |

maypen.ca is expected to be amber for now (classical-only hosting). The HUD treats a file older than
26h as "scan failed" (red).

### Install on the VPS (Romaine)

Run these yourself on the VPS, from an up-to-date checkout in `/opt/maypen-scorecard`:

```bash
# 1. Scan job: every 6 hours, output in /opt/maypen-scorecard/data/pqc
sudo install -d -o scorecard -g scorecard /opt/maypen-scorecard/data/pqc
sudo cp deploy/pqc-status.service deploy/pqc-status.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pqc-status.timer
sudo systemctl start pqc-status.service          # first run now
systemctl list-timers pqc-status.timer           # next run time
ls -l /opt/maypen-scorecard/data/pqc             # 3 domain files + index.json

# 2. Read token for the HUD endpoint, written straight into the env file (never printed)
sudo sh -c 'umask 077; printf "SCORECARD_PQC_TOKEN=%s\nSCORECARD_PQC_DIR=/opt/maypen-scorecard/data/pqc\n" "$(openssl rand -hex 32)" >> /opt/maypen-scorecard/.env'
sudo systemctl restart scorecard
```

The endpoint stays OFF (404) until `SCORECARD_PQC_TOKEN` is set. To rotate the token, delete that line
from `.env`, run the `openssl` line again and restart. If the token ever appears in a log, PR or
chat, rotate it.

### Read endpoint

| Route | Returns |
|---|---|
| `GET /api/pqc` | `index.json` (all domains + worst status) |
| `GET /api/pqc/<domain>` | that domain's JSON |

Auth: `Authorization: Bearer <token>`, compared in constant time. Missing or wrong token: 401 (after
a 1s delay). Read-only: GET only, serves only `*.json` directly inside `SCORECARD_PQC_DIR`, and the
files hold scan results only, no secrets. It is served by the existing app on 127.0.0.1:8090, so the
HUD reaches it through the existing Cloudflare Tunnel: no new ports.

## Roadmap

1. **Scheduled monitoring:** re-scan saved domains and alert on DNS, SPF, DMARC, certificate or exposure changes (the scan history is already stored for diffing)
2. **MFA & account hygiene** for Microsoft 365 and Google Workspace
3. Phishing-triage inbox and incident-response playbooks
4. White-label reports for IT consultants and MSPs

## Brand

All UI, the PDF report and graphics use the Maypen brand kit in [`brand/`](brand/BRAND.md): the logo mark (SVG/PNG), wordmark images, colour tokens, the Space Grotesk and JetBrains Mono fonts, and the `$ think like an attacker. build the defense.` tagline. Reuse that folder in every Maypen project rather than recreating the logo.

## License

MIT © Maypen Cybersecurity
