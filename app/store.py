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
"""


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

    def get(self, sid: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT id, result FROM scans WHERE id=?", (sid,)).fetchone()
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

    def purge(self, older_than: timedelta) -> int:
        cutoff = (self._now() - older_than).isoformat()
        with self._lock:
            n = self._db.execute("DELETE FROM scans WHERE created_at<?", (cutoff,)).rowcount
            self._db.commit()
        return n
