"""Tests for .github/scripts/secret_scan_summary.py (Drift Guard summary)."""
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest


def _load():
    here = Path(__file__).resolve()
    for parent in here.parents:
        script = parent / ".github" / "scripts" / "secret_scan_summary.py"
        if script.is_file():
            spec = importlib.util.spec_from_file_location("secret_scan_summary", script)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise RuntimeError("secret_scan_summary.py not found")


sss = _load()
NOW = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
FAKE = "AKIA" + "Q" * 16  # looks like a key; must never reach the summary


def _report(tmp_path, data):
    p = tmp_path / "gitleaks.json"
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return p


def _finding(file="app/config.py", line=12, rule="aws-access-token"):
    return {
        "RuleID": rule,
        "File": file,
        "StartLine": line,
        "Secret": FAKE,
        "Match": f"key = '{FAKE}'",
        "Commit": "abc123",
        "Author": "someone",
        "Email": "someone@example.com",
    }


def test_clean_scan_is_green(tmp_path):
    s = sss.summarize(_report(tmp_path, []), 0, "MaypenCS/x", "agents/maypen", NOW)
    assert s == {
        "repo": "MaypenCS/x",
        "branch": "agents/maypen",
        "scanned_at": "2026-12-06T12:00:00Z",
        "status": "green",
        "findings": [],
    }


def test_empty_report_file_is_green(tmp_path):
    s = sss.summarize(_report(tmp_path, ""), 0, "r", "b", NOW)
    assert s["status"] == "green"


def test_findings_are_red_and_only_file_line_rule(tmp_path):
    rep = _report(tmp_path, [_finding("b.py", 3), _finding("a.py", 9, "generic-api-key")])
    s = sss.summarize(rep, 2, "r", "b", NOW)
    assert s["status"] == "red"
    assert s["findings"] == [
        {"file": "a.py", "line": 9, "rule": "generic-api-key"},
        {"file": "b.py", "line": 3, "rule": "aws-access-token"},
    ]
    dumped = json.dumps(s)
    assert FAKE not in dumped
    for leaked in ("Secret", "Match", "Commit", "Author", "Email", "someone"):
        assert leaked not in dumped


def test_findings_with_exit_zero_still_red(tmp_path):
    s = sss.summarize(_report(tmp_path, [_finding()]), 0, "r", "b", NOW)
    assert s["status"] == "red"


@pytest.mark.parametrize("code", [1, 126, 127])
def test_gitleaks_crash_is_red(tmp_path, code):
    s = sss.summarize(_report(tmp_path, []), code, "r", "b", NOW)
    assert s["status"] == "red"
    assert "exited" in s["error"]


def test_missing_report_is_red(tmp_path):
    s = sss.summarize(tmp_path / "nope.json", 0, "r", "b", NOW)
    assert s["status"] == "red" and s["findings"] == []


def test_garbage_report_is_red_without_echoing_it(tmp_path):
    s = sss.summarize(_report(tmp_path, "{not json " + FAKE), 0, "r", "b", NOW)
    assert s["status"] == "red"
    assert FAKE not in json.dumps(s)


def test_non_list_report_is_red(tmp_path):
    s = sss.summarize(_report(tmp_path, {"Secret": FAKE}), 0, "r", "b", NOW)
    assert s["status"] == "red"
    assert FAKE not in json.dumps(s)


def test_main_writes_summary_and_exit_code(tmp_path, capsys):
    out = tmp_path / "summary.json"
    rc = sss.main(["--report", str(_report(tmp_path, [])), "--exit-code", "0",
                   "--repo", "r", "--branch", "b", "--out", str(out)])
    assert rc == 0
    assert json.loads(out.read_text())["status"] == "green"

    rc = sss.main(["--report", str(_report(tmp_path, [_finding()])), "--exit-code", "2",
                   "--repo", "r", "--branch", "b", "--out", str(out)])
    assert rc == 1
    assert json.loads(out.read_text())["status"] == "red"
    assert FAKE not in capsys.readouterr().out
