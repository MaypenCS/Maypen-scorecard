"""scripts/backup.sh: timestamped, integrity-checked SQLite copy (runs offline, no VPS)."""
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "backup.sh"
NAME = re.compile(r"^scorecard_\d{4}-\d{2}-\d{2}_\d{6}Z\.db$")


def _bash():
    if os.name == "nt":  # prefer Git Bash over the WSL launcher on Windows
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.exists() else None
    return shutil.which("bash")


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")


def _run(*args, env_extra=None):
    env = dict(os.environ, PYTHON=sys.executable)
    env.pop("SCORECARD_DB", None)
    env.pop("SCORECARD_BACKUP_DIR", None)
    env.update(env_extra or {})
    return subprocess.run(
        [BASH, SCRIPT.as_posix(), *args], capture_output=True, text=True, env=env, timeout=60
    )


def _make_db(path: Path, rows=3):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE scans (id TEXT PRIMARY KEY, domain TEXT)")
    db.executemany("INSERT INTO scans VALUES (?, ?)", [(f"id{i}", f"d{i}.ca") for i in range(rows)])
    db.commit()
    db.close()


def _check_copy(result, dest: Path, rows=3):
    assert result.returncode == 0, result.stderr
    lines = result.stdout.strip().splitlines()
    assert len(lines) == 1, "stdout must be just the backup path"
    out = Path(lines[0])
    assert out.parent.resolve() == dest.resolve()
    assert NAME.match(out.name), out.name
    copy = sqlite3.connect(out)
    assert copy.execute("SELECT count(*) FROM scans").fetchone()[0] == rows
    copy.close()
    return out


@pytest.mark.parametrize("no_cli", ["0", "1"], ids=["cli-if-present", "python-fallback"])
def test_backup_makes_timestamped_copy(tmp_path, no_cli):
    src, dest = tmp_path / "scorecard.db", tmp_path / "backups" / "nested"
    _make_db(src)
    res = _run(src.as_posix(), dest.as_posix(), env_extra={"SCORECARD_BACKUP_NO_CLI": no_cli})
    _check_copy(res, dest)
    # the original is untouched
    assert sqlite3.connect(src).execute("SELECT count(*) FROM scans").fetchone()[0] == 3


def test_backup_uses_env_defaults(tmp_path):
    src, dest = tmp_path / "data.db", tmp_path / "bk"
    _make_db(src, rows=5)
    res = _run(env_extra={"SCORECARD_DB": src.as_posix(), "SCORECARD_BACKUP_DIR": dest.as_posix()})
    _check_copy(res, dest, rows=5)


def test_backup_while_a_connection_is_open(tmp_path):
    src, dest = tmp_path / "scorecard.db", tmp_path / "bk"
    _make_db(src)
    live = sqlite3.connect(src)  # the app keeps a connection open
    live.execute("INSERT INTO scans VALUES ('late', 'late.ca')")
    live.commit()
    try:
        _check_copy(_run(src.as_posix(), dest.as_posix()), dest, rows=4)
    finally:
        live.close()


def test_missing_database_fails_without_creating_files(tmp_path):
    dest = tmp_path / "bk"
    res = _run((tmp_path / "nope.db").as_posix(), dest.as_posix())
    assert res.returncode != 0
    assert "database not found" in res.stderr
    assert res.stdout == ""
    assert not dest.exists()


@pytest.mark.parametrize("no_cli", ["0", "1"], ids=["cli-if-present", "python-fallback"])
def test_corrupt_database_leaves_no_partial_copy(tmp_path, no_cli):
    src, dest = tmp_path / "scorecard.db", tmp_path / "bk"
    src.write_bytes(b"this is not a sqlite database" * 100)
    res = _run(src.as_posix(), dest.as_posix(), env_extra={"SCORECARD_BACKUP_NO_CLI": no_cli})
    assert res.returncode != 0
    assert res.stdout == ""
    assert list(dest.glob("*")) == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_backup_is_owner_only(tmp_path):
    src, dest = tmp_path / "scorecard.db", tmp_path / "bk"
    _make_db(src)
    out = _check_copy(_run(src.as_posix(), dest.as_posix()), dest)
    assert out.stat().st_mode & 0o077 == 0
    assert dest.stat().st_mode & 0o077 == 0
