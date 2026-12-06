#!/usr/bin/env python3
"""Turn a gitleaks JSON report into a small, secret-free status summary.

Used by .github/workflows/secret-scan.yml. The summary is what the MaypenCS
Command Center (Drift Guard panel) reads, so it must never carry a secret:
only the file, line and rule of each finding are copied out of the report.

Status rules:
  green - gitleaks exited 0 and reported no findings
  red   - gitleaks reported findings, exited with any other code (scan
          failed), or the report is missing / unreadable
  amber - never set here; the HUD uses it for a stale scan (> 26h old)

Usage:
  secret_scan_summary.py --report gitleaks.json --exit-code N \
      --repo OWNER/NAME --branch BRANCH --out summary.json
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# gitleaks is run with --exit-code 2, so 2 means "leaks found".
LEAKS_EXIT_CODE = 2


def _findings(report: object) -> list[dict]:
    """Copy only file/line/rule out of each finding (never Secret/Match)."""
    if not isinstance(report, list):
        raise ValueError("gitleaks report is not a JSON list")
    out = []
    for item in report:
        if not isinstance(item, dict):
            raise ValueError("gitleaks finding is not a JSON object")
        line = item.get("StartLine")
        out.append(
            {
                "file": str(item.get("File", "")),
                "line": line if isinstance(line, int) else None,
                "rule": str(item.get("RuleID", "")),
            }
        )
    out.sort(key=lambda f: (f["file"], f["line"] or 0, f["rule"]))
    return out


def summarize(
    report_path: Path | None,
    exit_code: int,
    repo: str,
    branch: str,
    now: datetime | None = None,
) -> dict:
    scanned_at = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    summary = {
        "repo": repo,
        "branch": branch,
        "scanned_at": scanned_at,
        "status": "red",
        "findings": [],
    }
    try:
        if report_path is None or not report_path.is_file():
            raise ValueError("gitleaks report not found")
        text = report_path.read_text(encoding="utf-8").strip()
        findings = _findings(json.loads(text) if text else [])
    except (OSError, ValueError) as exc:  # json.JSONDecodeError is a ValueError
        summary["error"] = f"scan failed: {exc.__class__.__name__}"
        return summary

    summary["findings"] = findings
    if exit_code == 0 and not findings:
        summary["status"] = "green"
    elif exit_code not in (0, LEAKS_EXIT_CODE):
        summary["error"] = f"scan failed: gitleaks exited {exit_code}"
    return summary


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--exit-code", type=int, required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--branch", required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args(argv)

    summary = summarize(args.report, args.exit_code, args.repo, args.branch)
    args.out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(
        f"secret scan: {summary['status']} "
        f"({len(summary['findings'])} finding(s)) for {args.repo}@{args.branch}"
    )
    for f in summary["findings"]:
        print(f"  {f['file']}:{f['line']}  {f['rule']}")
    # Exit non-zero on red so the Actions run itself shows as failed.
    return 0 if summary["status"] == "green" else 1


if __name__ == "__main__":
    sys.exit(main())
