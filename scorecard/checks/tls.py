"""TLS certificate and protocol checks for the apex and www hosts.

Connections are made to IPs we've already resolved and verified as public, with SNI set to the
hostname — so a scan can never be steered at an internal address (including via DNS rebinding).
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID, ExtensionOID

from ..models import Finding, PASS, WARN, FAIL, INFO, ERROR
from . import pqc

# NIST post-quantum signature OIDs (FIPS 204 ML-DSA) - cryptography may not have names for them yet.
PQ_SIG_OIDS = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
               "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}

CAT = "web"
TIMEOUT = 6


def _connect(ip: str, host: str, ctx: ssl.SSLContext) -> ssl.SSLSocket:
    sock = socket.create_connection((ip, 443), timeout=TIMEOUT)
    try:
        return ctx.wrap_socket(sock, server_hostname=host)
    except Exception:
        sock.close()
        raise


def _sig_alg(c: x509.Certificate) -> str:
    oid = c.signature_algorithm_oid
    if oid.dotted_string in PQ_SIG_OIDS:
        return PQ_SIG_OIDS[oid.dotted_string]
    name = getattr(oid, "_name", "") or ""
    return name if name and name != "Unknown OID" else oid.dotted_string


def _key_desc(c: x509.Certificate) -> str | None:
    try:
        k = c.public_key()
    except Exception:  # unknown (e.g. post-quantum) key types
        return None
    if isinstance(k, rsa.RSAPublicKey):
        return f"RSA {k.key_size}-bit"
    if isinstance(k, ec.EllipticCurvePublicKey):
        return f"EC {k.curve.name}"
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(k, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(k, dsa.DSAPublicKey):
        return f"DSA {k.key_size}-bit"
    return type(k).__name__


def _cert_info(der: bytes) -> dict:
    c = x509.load_der_x509_certificate(der)

    def cn(name):
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME) or name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return attrs[0].value if attrs else name.rfc4514_string()
    try:
        sans = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    return {"subject": cn(c.subject), "issuer": cn(c.issuer), "not_after": c.not_valid_after_utc,
            "not_before": c.not_valid_before_utc, "sans": sans, "self_signed": c.issuer == c.subject,
            "sig_alg": _sig_alg(c), "key": _key_desc(c)}


def probe(ip: str, host: str) -> dict:
    """Returns dict with keys: ok, error, version, cert (info dict) — never raises."""
    out: dict = {"ok": False, "error": None, "version": None, "cert": None}
    ctx = ssl.create_default_context()
    try:
        with _connect(ip, host, ctx) as s:
            out["ok"], out["version"] = True, s.version()
            out["cert"] = _cert_info(s.getpeercert(binary_form=True))
            return out
    except ssl.SSLCertVerificationError as e:
        out["error"] = e.verify_message or str(e)
    except (ssl.SSLError, OSError) as e:
        out["error"] = f"{e.__class__.__name__}: {e}"
        return out
    # Verification failed — fetch the cert anyway (no trust) to explain why.
    raw = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    raw.check_hostname, raw.verify_mode = False, ssl.CERT_NONE
    try:
        with _connect(ip, host, raw) as s:
            out["version"] = s.version()
            out["cert"] = _cert_info(s.getpeercert(binary_form=True))
    except (ssl.SSLError, OSError, ValueError):
        pass
    return out


def legacy_tls_accepted(ip: str, host: str) -> bool | None:
    """True if server negotiates TLS 1.0/1.1, False if it refuses, None if we can't test locally."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        with _connect(ip, host, ctx):
            return True
    except ssl.SSLError as e:
        msg = str(e).upper()
        if "NO_PROTOCOLS_AVAILABLE" in msg:   # our own OpenSSL build can't speak TLS 1.0/1.1
            return None
        return False                           # server refused (protocol alert / unsupported protocol)
    except OSError:
        return None


def assess(host: str, res: dict, now: datetime | None = None) -> Finding:
    now = now or datetime.now(timezone.utc)
    fid = "tls_" + ("www" if host.startswith("www.") else "apex")
    f = Finding(fid, CAT, f"HTTPS certificate — {host}", FAIL, "high", 4,
                owner_fix="Fix your website's security certificate — visitors are seeing (or will soon see) a 'Not secure' warning.",
                tech_fix=f"Install a valid certificate covering {host} (e.g. Let's Encrypt with auto-renewal or Cloudflare edge certs).")
    cert = res.get("cert")
    if cert:
        f.data = {"issuer": cert["issuer"], "subject": cert["subject"], "not_after": cert["not_after"].isoformat(),
                  "version": res.get("version"), "sans": cert["sans"][:20],
                  "sig_alg": cert.get("sig_alg"), "key": cert.get("key")}
    if not res["ok"]:
        if not cert:
            f.status, f.severity = WARN, "medium"
            f.detail = f"No HTTPS service reachable on {host}:443 ({res['error']})."
            f.owner_fix = f"{host} doesn't answer securely. If it's meant to be a website address, it needs HTTPS."
            f.tech_fix = f"Serve HTTPS on {host}, or remove the DNS record if it's unused."
            return f
        if cert["not_after"] < now:
            f.severity = "critical"
            f.detail = f"Certificate EXPIRED on {cert['not_after'].date()} (issuer {cert['issuer']})."
        elif cert["self_signed"]:
            f.detail = "Self-signed certificate — browsers will show a security warning."
        else:
            f.detail = f"Certificate not trusted: {res['error']} (subject {cert['subject']}, issuer {cert['issuer']})."
        return f
    days = (cert["not_after"] - now).days
    f.data["days_left"] = days
    if days < 7:
        f.status, f.severity = FAIL, "critical"
        f.detail = f"Valid but expires in {days} days."
    elif days < 21:
        f.status, f.severity = WARN, "medium"
        f.detail = f"Valid but expires in {days} days — confirm auto-renewal is working."
        f.owner_fix = "Your website certificate expires soon — check it renews automatically."
    else:
        f.status, f.owner_fix, f.tech_fix = PASS, "", ""
        f.detail = f"Valid {res['version']} certificate from {cert['issuer']}, expires {cert['not_after'].date()} ({days} days)."
    if res["version"] in ("TLSv1", "TLSv1.1", "SSLv3"):
        f.status = FAIL
        f.detail += f" Negotiated obsolete {res['version']}."
    return f


def run(domain: str, ips: dict[str, list[str]]) -> tuple[list[Finding], dict[str, bool]]:
    """ips maps host -> verified public IPs. Returns findings and host->https_ok map for the web checks."""
    findings, https_ok = [], {}
    legacy_tested = pq_tested = False
    for host in (domain, f"www.{domain}"):
        host_ips = ips.get(host) or []
        if not host_ips:
            if host == domain:
                findings.append(Finding("tls_apex", CAT, f"HTTPS certificate — {host}", INFO, "low", 0,
                                        detail=f"{host} has no public address, so there's no website to check."))
            continue
        res = probe(host_ips[0], host)
        https_ok[host] = res["ok"]
        findings.append(assess(host, res))
        if res["ok"] and not legacy_tested:
            legacy_tested = True
            legacy = legacy_tls_accepted(host_ips[0], host)
            lf = Finding("legacy_tls", CAT, "Obsolete TLS 1.0/1.1", PASS, "medium", 2)
            if legacy is True:
                lf.status = WARN
                lf.detail = f"{host} still accepts TLS 1.0/1.1, which have known weaknesses."
                lf.tech_fix = "Set the minimum TLS version to 1.2 on the web server/CDN (Cloudflare: SSL/TLS → Edge Certificates → Minimum TLS Version)."
                lf.owner_fix = "Switch off old, weak encryption versions on your website."
            elif legacy is False:
                lf.detail = "Server refuses TLS 1.0/1.1."
            else:
                lf.status, lf.weight, lf.detail = INFO, 0, "Legacy TLS could not be tested from this scanner."
            findings.append(lf)
        if res["ok"] and not pq_tested:
            # One ordinary handshake offering the hybrid post-quantum group; informational only.
            pq_tested = True
            try:
                findings.append(pqc.assess(host, pqc.probe(host_ips[0], host), res.get("cert")))
            except Exception as e:  # never let the informational check break the TLS section
                findings.append(Finding("pq_kex", CAT, "Post-quantum key exchange", INFO, "low", 0,
                                        detail=f"Post-quantum check failed: {e.__class__.__name__}"))
    return findings, https_ok
