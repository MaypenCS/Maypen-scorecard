"""Command line: python -m scorecard example.ca [--pdf report.pdf] [--json]"""
from __future__ import annotations

import argparse
import json
import sys

from .engine import BlockedTarget, scan
from .net import InvalidDomain
from .report_pdf import build_pdf

ICON = {"pass": "\033[32m✔\033[0m", "warn": "\033[33m!\033[0m", "fail": "\033[31m✘\033[0m",
        "info": "\033[90m·\033[0m", "error": "\033[90m?\033[0m"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="scorecard", description="Maypen passive security scorecard")
    ap.add_argument("domain")
    ap.add_argument("--pdf", help="write the PDF report to this path")
    ap.add_argument("--json", action="store_true", help="print raw JSON")
    a = ap.parse_args(argv)
    try:
        result = scan(a.domain)
    except (InvalidDomain, BlockedTarget) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"\n  {result['domain']}  —  grade {result['grade']}  ({result['score']}/100)\n")
        for key, c in result["categories"].items():
            print(f"  [{c['label']}] {c['score'] if c['score'] is not None else '—'}")
            for f in result["findings"]:
                if f["category"] == key:
                    print(f"    {ICON[f['status']]} {f['title']}: {f['detail']}")
        if result["plan"]:
            print("\n  Priority fixes:")
            for p in result["plan"][:8]:
                print(f"   {p['priority']}. {p['title']} — {p['tech_fix']}")
        print()
    if a.pdf:
        with open(a.pdf, "wb") as fh:
            fh.write(build_pdf(result))
        print(f"  PDF written to {a.pdf}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
