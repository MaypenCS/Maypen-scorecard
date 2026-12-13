"""SQLite storage for scan results (also the history the monitoring phase will diff against)."""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    created_at TEXT NOT NULL,
    requester TEXT NOT NULL,      -- salted hash of client IP, never the raw IP
    score INTEGER, grade TEXT,
    result TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_domain ON scans(domain, created_at);
CREATE INDEX IF NOT EXISTS scans_req ON scans(requester, created_at);
-- Anonymous usage counters for the private /stats page: no IP, no domain, no user id.
CREATE TABLE IF NOT EXISTS events (
    created_at TEXT NOT NULL,
    kind TEXT NOT NULL,           -- visit | scan | cached | pdf
    source TEXT NOT NULL,         -- utm_source or referrer family, e.g. facebook, google, direct
    grade TEXT
);
CREATE INDEX IF NOT EXISTS events_t ON events(created_at);
"""

EVENT_KINDS = ("visit", "scan", "cached", "pdf")


class Store:
    def __init__(self, path: str):
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._db.executescript(SCHEMA)

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    def save(self, result: dict, requester: str) -> str:
        sid = uuid.uuid4().hex
        with self._lock:
            self._db.execute("INSERT INTO scans VALUES (?,?,?,?,?,?,?)",
                             (sid, result["domain"], self._now().isoformat(), requester, result["score"],
                              result["grade"], json.dumps(result)))
            self._db.commit()
        return sid

    def get(self, sid: str, max_age: timedelta | None = None) -> dict | None:
        """A saved scan, or None. With max_age, a scan older than that counts as gone even if
        the purge hasn't deleted it yet, so the retention promise holds between purges."""
        sql, args = "SELECT id, result FROM scans WHERE id=?", [sid]
        if max_age is not None:
            sql += " AND created_at>=?"
            args.append((self._now() - max_age).isoformat())
        with self._lock:
            row = self._db.execute(sql, args).fetchone()
        if not row:
            return None
        return {"id": row["id"], **json.loads(row["result"])}

    def recent_for_domain(self, domain: str, max_age: timedelta) -> dict | None:
        since = (self._now() - max_age).isoformat()
        with self._lock:
            row = self._db.execute("SELECT id, result FROM scans WHERE domain=? AND created_at>=? "
                                   "ORDER BY created_at DESC LIMIT 1", (domain, since)).fetchone()
        return {"id": row["id"], **json.loads(row["result"])} if row else None

    def count_by_requester(self, requester: str, window: timedelta) -> int:
        since = (self._now() - window).isoformat()
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM scans WHERE requester=? AND created_at>=?",
                                    (requester, since)).fetchone()[0]

    def log_event(self, kind: str, source: str, grade: str | None = None) -> None:
        if kind not in EVENT_KINDS:
            return
        with self._lock:
            self._db.execute("INSERT INTO events VALUES (?,?,?,?)", (self._now().isoformat(), kind, source, grade))
            self._db.commit()

    def stats(self, days: int = 30) -> dict:
        """Aggregates for the stats page. Days are UTC calendar days."""
        now = self._now()
        since = (now - timedelta(days=days)).isoformat()
        with self._lock:
            q = self._db.execute
            def totals(delta):
                rows = q("SELECT kind, COUNT(*) FROM events WHERE created_at>=? GROUP BY kind",
                         ((now - delta).isoformat(),)).fetchall()
                return {k: 0 for k in EVENT_KINDS} | {r[0]: r[1] for r in rows}
            out = {"day": totals(timedelta(days=1)), "week": totals(timedelta(days=7)), "month": totals(timedelta(days=days))}
            daily = {}
            for d, k, n in q("SELECT substr(created_at,1,10), kind, COUNT(*) FROM events WHERE created_at>=? "
                             "GROUP BY 1,2", (since,)).fetchall():
                daily.setdefault(d, {x: 0 for x in EVENT_KINDS})[k] = n
            out["daily"] = [(d, daily.get(d, {x: 0 for x in EVENT_KINDS})) for d in
                            ((now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(min(days, 14)))]
            sources = {}
            for src, k, n in q("SELECT source, kind, COUNT(*) FROM events WHERE created_at>=? GROUP BY 1,2",
                               (since,)).fetchall():
                sources.setdefault(src, {x: 0 for x in EVENT_KINDS})[k] = n
            out["sources"] = sorted(sources.items(), key=lambda kv: -(kv[1]["visit"] + kv[1]["scan"]))
            out["grades"] = dict(q("SELECT grade, COUNT(*) FROM events WHERE kind='scan' AND grade IS NOT NULL "
                                   "AND created_at>=? GROUP BY grade", (since,)).fetchall())
        return out

    def purge_if_due(self, older_than: timedelta, every: timedelta = timedelta(hours=1)) -> int | None:
        """Run purge() at most once per `every`; returns the deleted count, or None if not due."""
        now = self._now()
        last = getattr(self, "_last_purge", None)
        if last is not None and now - last < every:
            return None
        self._last_purge = now
        return self.purge(older_than)

    def purge(self, older_than: timedelta) -> int:
        cutoff = (self._now() - older_than).isoformat()
        with self._lock:
            n = self._db.execute("DELETE FROM scans WHERE created_at<?", (cutoff,)).rowcount
            ev_cut = (self._now() - timedelta(days=400)).isoformat()
            self._db.execute("DELETE FROM events WHERE created_at<?", (ev_cut,))
            self._db.commit()
        return n
