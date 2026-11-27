import base64
import importlib
import os

os.environ["SCORECARD_DB"] = ":memory:"


def _client(monkeypatch, password="s3cret"):
    from fastapi.testclient import TestClient
    monkeypatch.setenv("SCORECARD_STATS_PASSWORD", password)
    import app.main as m
    m = importlib.reload(m)
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    return m, TestClient(m.app)


def _auth(pw):
    return {"Authorization": "Basic " + base64.b64encode(f"me:{pw}".encode()).decode()}


def test_clean_source():
    from app.main import clean_source
    assert clean_source("Facebook") == "facebook"
    assert clean_source("") == "direct"
    assert clean_source("<script>x</script>") == "scriptxscript"
    assert len(clean_source("a" * 60)) == 32


def test_stats_requires_password(monkeypatch):
    _, c = _client(monkeypatch)
    r = c.get("/stats")
    assert r.status_code == 401 and "Basic" in r.headers["www-authenticate"]
    assert c.get("/stats", headers=_auth("wrong")).status_code == 401


def test_stats_disabled_without_password(monkeypatch):
    _, c = _client(monkeypatch, password="")
    assert c.get("/stats").status_code == 404


def test_visits_scans_and_sources(monkeypatch):
    m, c = _client(monkeypatch)
    for _ in range(3):
        assert c.post("/api/hit", json={"kind": "visit", "source": "facebook"}).status_code == 204
    c.post("/api/hit", json={"kind": "visit", "source": ""})
    c.post("/api/hit", json={"kind": "bogus", "source": "x"})   # ignored
    m.store.log_event("scan", "facebook", "C")
    m.store.log_event("cached", "facebook", "C")
    m.store.log_event("pdf", "facebook")
    s = m.store.stats(30)
    assert s["day"]["visit"] == 4 and s["day"]["scan"] == 1 and s["day"]["cached"] == 1
    src = dict(s["sources"])
    assert src["facebook"]["visit"] == 3 and src["direct"]["visit"] == 1
    assert s["grades"] == {"C": 1}
    r = c.get("/stats", headers=_auth("s3cret"))
    assert r.status_code == 200 and "no-store" in r.headers["cache-control"]
    assert "facebook" in r.text and "Scorecard traffic" in r.text and "67%" in r.text
