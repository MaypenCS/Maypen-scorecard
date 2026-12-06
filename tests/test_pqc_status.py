import importlib
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from scorecard import pqc_status as ps

os.environ["SCORECARD_DB"] = ":memory:"
NOW = datetime(2026, 12, 6, 18, 0, tzinfo=timezone.utc)
TOKEN = "t" * 64


def rec(**kw):
    base = {"tls_versions": ["TLSv1.3", "TLSv1.2"], "legacy_tls": False, "pq_hybrid": True,
            "cert_valid": True, "cert_expires": (NOW + timedelta(days=80)).isoformat()}
    base.update(kw)
    return base


# ---- status rules -------------------------------------------------------------------------------

def test_green_when_all_pass():
    assert ps.evaluate(rec(), NOW) == ("green", [])


def test_amber_without_hybrid_pq():
    status, reasons = ps.evaluate(rec(pq_hybrid=False), NOW)
    assert status == "amber" and "X25519MLKEM768" in reasons[0]


def test_amber_cert_expiring_under_30_days():
    status, reasons = ps.evaluate(rec(cert_expires=(NOW + timedelta(days=29)).isoformat()), NOW)
    assert status == "amber" and "29 days" in reasons[0]
    assert ps.evaluate(rec(cert_expires=(NOW + timedelta(days=31)).isoformat()), NOW)[0] == "green"


def test_red_legacy_tls_accepted():
    assert ps.evaluate(rec(legacy_tls=True), NOW)[0] == "red"
    assert ps.evaluate(rec(tls_versions=["TLSv1.2", ps.LEGACY]), NOW)[0] == "red"


def test_legacy_untestable_is_not_red():
    assert ps.evaluate(rec(legacy_tls=None), NOW)[0] == "green"


def test_red_invalid_cert_beats_amber():
    status, reasons = ps.evaluate(rec(cert_valid=False, cert_error="expired", pq_hybrid=False), NOW)
    assert status == "red" and reasons[0] == "certificate invalid: expired" and len(reasons) == 2


def test_red_scan_failed():
    status, reasons = ps.evaluate({"scan_error": "OSError: timed out"}, NOW)
    assert status == "red" and reasons == ["scan failed: OSError: timed out"]


def test_worst():
    assert ps.worst(["green", "amber"]) == "amber"
    assert ps.worst(["green", "red", "amber"]) == "red"
    assert ps.worst([]) == "red"


def test_scan_domain_never_raises(monkeypatch):
    def boom(host):
        raise OSError("no route")
    monkeypatch.setattr(ps, "_first_public_ip", boom)
    r = ps.scan_domain("example.com", NOW)
    assert r["status"] == "red" and r["reasons"][0].startswith("scan failed")
    assert r["scanned_at"] == "2026-12-06T18:00:00Z"
    assert list(r)[:8] == ["domain", "scanned_at", "tls_versions", "pq_hybrid", "cert_valid",
                           "cert_expires", "status", "reasons"]


def test_scan_domain_with_fake_probes(monkeypatch):
    monkeypatch.setattr(ps, "_first_public_ip", lambda h: "203.0.113.5")
    monkeypatch.setattr(ps.tls, "probe", lambda ip, h: {"ok": True, "version": "TLSv1.3", "error": None,
                                                        "cert": {"not_after": NOW + timedelta(days=60)}})
    monkeypatch.setattr(ps, "_accepts_tls12", lambda ip, h: True)
    monkeypatch.setattr(ps.tls, "legacy_tls_accepted", lambda ip, h: False)
    monkeypatch.setattr(ps.pqc, "probe", lambda ip, h: {"ok": True, "pq": False, "group": "x25519"})
    r = ps.scan_domain("maypen.ca", NOW)
    assert r["status"] == "amber" and r["tls_versions"] == ["TLSv1.3", "TLSv1.2"]
    assert r["cert_valid"] is True and r["cert_expires"] == "2027-02-04T18:00:00Z"


def test_run_writes_files(tmp_path):
    fake = lambda d: {"domain": d, "status": "green" if d == "a.com" else "amber", "reasons": []}
    index = ps.run(["a.com", "b.com"], tmp_path, scanner=fake)
    assert index["worst"] == "amber"
    assert json.loads((tmp_path / "a.com.json").read_text())["status"] == "green"
    assert json.loads((tmp_path / "index.json").read_text())["domains"][1]["domain"] == "b.com"
    assert not list(tmp_path.glob("*.tmp"))


# ---- read-only endpoint -------------------------------------------------------------------------

def _client(monkeypatch, tmp_path, token=TOKEN):
    from fastapi.testclient import TestClient
    monkeypatch.setenv("SCORECARD_PQC_TOKEN", token)
    monkeypatch.setenv("SCORECARD_PQC_DIR", str(tmp_path / "pqc"))
    import app.main as m
    m = importlib.reload(m)
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    return TestClient(m.app)


@pytest.fixture
def pqc_dir(tmp_path):
    d = tmp_path / "pqc"
    d.mkdir()
    (d / "index.json").write_text('{"worst": "amber"}')
    (d / "maypen.ca.json").write_text('{"domain": "maypen.ca", "status": "amber"}')
    (tmp_path / "secret.json").write_text('{"nope": 1}')
    return tmp_path


def _bearer(t=TOKEN):
    return {"Authorization": f"Bearer {t}"}


def test_endpoint_off_without_token(monkeypatch, pqc_dir):
    c = _client(monkeypatch, pqc_dir, token="")
    assert c.get("/api/pqc", headers=_bearer()).status_code == 404
    assert c.get("/api/pqc/maypen.ca", headers=_bearer("")).status_code == 404


def test_endpoint_requires_bearer(monkeypatch, pqc_dir):
    c = _client(monkeypatch, pqc_dir)
    r = c.get("/api/pqc")
    assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Bearer")
    assert TOKEN not in r.text
    assert c.get("/api/pqc", headers=_bearer("wrong")).status_code == 401
    assert c.get("/api/pqc", headers={"Authorization": f"Basic {TOKEN}"}).status_code == 401


def test_endpoint_serves_files(monkeypatch, pqc_dir):
    c = _client(monkeypatch, pqc_dir)
    r = c.get("/api/pqc", headers=_bearer())
    assert r.status_code == 200 and r.json() == {"worst": "amber"}
    assert r.headers["cache-control"] == "no-store"
    assert c.get("/api/pqc/maypen.ca", headers=_bearer()).json()["status"] == "amber"
    assert c.get("/api/pqc/missing.com", headers=_bearer()).status_code == 404


def test_endpoint_blocks_traversal(monkeypatch, pqc_dir):
    c = _client(monkeypatch, pqc_dir)
    for bad in ("..%2Fsecret", "../secret", "secret", "index", "%2E%2E%2Fsecret.json"):
        assert c.get(f"/api/pqc/{bad}", headers=_bearer()).status_code == 404, bad


def test_endpoint_is_read_only(monkeypatch, pqc_dir):
    c = _client(monkeypatch, pqc_dir)
    assert c.post("/api/pqc", headers=_bearer()).status_code == 405
    assert c.put("/api/pqc/maypen.ca", headers=_bearer()).status_code == 405


def test_constant_time_compare_used(monkeypatch, pqc_dir):
    import app.main as m
    _client(monkeypatch, pqc_dir)
    import app.main as m2
    calls = []
    real = m2.secrets.compare_digest
    monkeypatch.setattr(m2.secrets, "compare_digest", lambda a, b: calls.append(1) or real(a, b))
    from fastapi.testclient import TestClient
    TestClient(m2.app).get("/api/pqc", headers=_bearer())
    assert calls
