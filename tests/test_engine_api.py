import os

import httpx
import pytest

from conftest import FakeResolver

os.environ["SCORECARD_DB"] = ":memory:"
os.environ["SCORECARD_RATE_LIMIT"] = "2"

from scorecard import engine  # noqa: E402
from scorecard.checks import tls  # noqa: E402
from scorecard.report_pdf import build_pdf  # noqa: E402

RECORDS = {
    ("acme.ca", "A"): ["93.184.215.14"], ("www.acme.ca", "A"): ["93.184.215.14"],
    ("acme.ca", "MX"): ["10 mx.acme.ca."], ("acme.ca", "NS"): ["ns1.cf.com.", "ns2.cf.com."],
    ("acme.ca", "TXT"): ["v=spf1 include:_spf.ionos.com ~all"],
    ("_dmarc.acme.ca", "TXT"): ["v=DMARC1; p=none"],
}


def fake_web(req):
    if "rdap" in req.url.host:
        return httpx.Response(200, json={"events": [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}]})
    if "crt.sh" in req.url.host:
        return httpx.Response(200, json=[{"name_value": "acme.ca\nstaging.acme.ca"}])
    if req.url.scheme == "http":
        return httpx.Response(301, headers={"location": f"https://{req.url.host}/"})
    return httpx.Response(200, headers={"strict-transport-security": "max-age=63072000"})


@pytest.fixture
def fake_tls(monkeypatch):
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    cert = {"subject": "acme.ca", "issuer": "Let's Encrypt", "not_after": now + timedelta(days=70),
            "not_before": now, "sans": ["acme.ca"], "self_signed": False,
            "sig_alg": "ecdsa-with-SHA256", "key": "EC secp256r1"}
    monkeypatch.setattr(tls, "probe", lambda ip, host: {"ok": True, "version": "TLSv1.3", "cert": cert, "error": None})
    monkeypatch.setattr(tls, "legacy_tls_accepted", lambda ip, host: False)
    monkeypatch.setattr(tls.pqc, "probe", lambda ip, host: {"ok": True, "version": "TLSv1.3", "group": "x25519",
                                                           "pq": False, "hrr": False, "error": None})


def run_scan(domain="acme.ca", records=RECORDS):
    client = httpx.Client(transport=httpx.MockTransport(fake_web))
    return engine.scan(domain, resolver=FakeResolver(records), client=client)


def test_full_scan(fake_tls, tmp_path):
    res = run_scan()
    assert res["domain"] == "acme.ca" and res["grade"] in "ABCDF"
    ids = {f["id"]: f["status"] for f in res["findings"]}
    assert ids["dmarc"] == "warn" and ids["spf"] == "pass" and ids["ct_subdomains"] == "warn"
    assert ids["tls_apex"] == "pass" and ids["domain_expiry"] == "pass"
    assert ids["pq_kex"] == "info"
    pq = next(f for f in res["findings"] if f["id"] == "pq_kex")
    assert pq["weight"] == 0 and pq["data"]["group"] == "x25519" and pq["data"]["cert_signature"] == "ecdsa-with-SHA256"
    pdf = build_pdf(res)
    assert pdf.startswith(b"%PDF") and len(pdf) > 3000
    (tmp_path / "r.pdf").write_bytes(pdf)


def test_private_ip_blocked():
    recs = {("intra.ca", "A"): ["10.0.0.5"]}
    with pytest.raises(engine.BlockedTarget):
        run_scan("intra.ca", recs)


def test_api_flow(fake_tls, monkeypatch):
    from fastapi.testclient import TestClient
    import app.main as m
    monkeypatch.setattr(m, "scan_fn", lambda d: run_scan(d))
    c = TestClient(m.app)
    assert c.post("/api/scan", json={"domain": "not a domain"}).status_code == 400
    r = c.post("/api/scan", json={"domain": "https://www.acme.ca/"})
    assert r.status_code == 200
    body = r.json()
    assert body["cached"] is False and len(body["id"]) == 32
    assert c.post("/api/scan", json={"domain": "acme.ca"}).json()["cached"] is True
    assert c.get(f"/api/scan/{body['id']}").json()["domain"] == "acme.ca"
    pdf = c.get(f"/api/scan/{body['id']}/report.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    assert c.get("/api/scan/../../etc").status_code == 404
    # rate limit (2/hour): one used above, second new domain ok, third refused
    assert c.post("/api/scan", json={"domain": "acme2.ca"}).status_code in (200, 422)
    assert c.post("/api/scan", json={"domain": "acme3.ca", "refresh": True}).status_code == 429
    home = c.get("/")
    assert home.status_code == 200 and "Content-Security-Policy" in home.headers
