"""Scan retention (SCORING.md R1): expired scans are gone at once, and the purge keeps running."""
from datetime import datetime, timedelta, timezone

from app.store import Store

RESULT = {"domain": "acme.ca", "score": 80, "grade": "B", "findings": []}


def make_store(monkeypatch, now):
    store = Store(":memory:")
    clock = {"now": now}
    monkeypatch.setattr(store, "_now", lambda: clock["now"])
    return store, clock


def test_get_hides_scans_past_retention(monkeypatch):
    t0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
    store, clock = make_store(monkeypatch, t0)
    sid = store.save(RESULT, "req")
    clock["now"] = t0 + timedelta(days=29)
    assert store.get(sid, max_age=timedelta(days=30))["grade"] == "B"
    clock["now"] = t0 + timedelta(days=31)
    assert store.get(sid, max_age=timedelta(days=30)) is None
    assert store.get(sid) is not None          # no max_age: raw lookup, row not purged yet


def test_purge_if_due_runs_at_most_hourly(monkeypatch):
    t0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
    store, clock = make_store(monkeypatch, t0)
    old = store.save(RESULT, "req")
    assert store.purge_if_due(timedelta(days=30)) == 0       # first call always runs
    clock["now"] = t0 + timedelta(minutes=30)
    assert store.purge_if_due(timedelta(days=30)) is None    # ran 30 minutes ago: not due
    clock["now"] = t0 + timedelta(days=31)
    new = store.save(RESULT, "req")
    assert store.purge_if_due(timedelta(days=30)) == 1       # due again: the old scan is deleted
    assert store.get(old) is None and store.get(new) is not None


def test_api_404_names_retention(monkeypatch):
    import os
    os.environ.setdefault("SCORECARD_DB", ":memory:")
    from fastapi.testclient import TestClient
    from app import main
    r = TestClient(main.app).get("/api/scan/" + "0" * 32)
    assert r.status_code == 404
    assert f"kept for {main.RETENTION.days} days" in r.json()["error"]
