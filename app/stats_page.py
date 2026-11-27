"""Private /stats page — server-rendered, Maypen brand, no scripts."""
from __future__ import annotations

from datetime import datetime
from html import escape

GRADE_COL = {"A": "#3BD17A", "B": "#8BD63B", "C": "#FFB224", "D": "#FF8A3D", "F": "#FF5A5A"}

CSS = """
*{box-sizing:border-box}html{background:#070B10}
body{margin:0;color:var(--mp-ink);font:15px/1.5 var(--mp-sans)}
.wrap{max-width:960px;margin:0 auto;padding:28px 20px 60px}
header{display:flex;align-items:center;gap:12px;border-bottom:1px solid var(--mp-border);padding-bottom:18px}
header img{height:34px}
.k{font:500 13px/1 var(--mp-mono);color:var(--mp-cyan);margin:30px 0 12px}
h1{font-size:30px;letter-spacing:-.5px;margin:6px 0 0}
.sub{color:var(--mp-muted);font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile{background:var(--mp-surface);border:1px solid var(--mp-border);border-radius:14px;padding:16px}
.tile b{display:block;font-size:30px;line-height:1.1}
.tile span{color:var(--mp-muted);font-size:13px}
.tile em{font-style:normal;color:var(--mp-muted);font:12px var(--mp-mono)}
.tile.hi b{color:var(--mp-lime)}
table{width:100%;border-collapse:collapse;background:var(--mp-surface);border:1px solid var(--mp-border);border-radius:14px;overflow:hidden}
th,td{padding:10px 12px;white-space:nowrap;text-align:right;border-bottom:1px solid var(--mp-border);font-variant-numeric:tabular-nums}
th{font:500 12px var(--mp-mono);color:var(--mp-muted);background:#0E1720}
th:first-child,td:first-child{text-align:left}
tr:last-child td{border-bottom:0}
td.src{font-family:var(--mp-mono);color:var(--mp-cyan)}
.bar{display:inline-block;height:8px;border-radius:4px;background:var(--mp-lime);vertical-align:middle;margin-right:8px}
.grades{display:flex;gap:10px;flex-wrap:wrap}
.g{background:var(--mp-surface);border:1px solid var(--mp-border);border-radius:12px;padding:10px 16px;font-weight:700}
.g i{font-style:normal;color:var(--mp-muted);font-weight:400;margin-left:6px}
.note{color:var(--mp-muted);font-size:13px;margin-top:28px;border-top:1px solid var(--mp-border);padding-top:16px}
code{font-family:var(--mp-mono);color:var(--mp-lime)}
"""


def _pct(a: int, b: int) -> str:
    return f"{round(100 * a / b)}%" if b else "—"


def _tile(label: str, n: int, extra: str = "", hi: bool = False) -> str:
    return f'<div class="tile{" hi" if hi else ""}"><b>{n:,}</b><span>{escape(label)}</span>' + \
           (f"<br><em>{escape(extra)}</em>" if extra else "") + "</div>"


def render(s: dict, version: str) -> str:
    m, w, d = s["month"], s["week"], s["day"]
    scans_m = m["scan"] + m["cached"]
    tiles = "".join([
        _tile("visitors · 24h", d["visit"]),
        _tile("scans · 24h", d["scan"] + d["cached"], hi=True),
        _tile("visitors · 7 days", w["visit"]),
        _tile("scans · 7 days", w["scan"] + w["cached"], hi=True),
        _tile("visitors · 30 days", m["visit"]),
        _tile("scans · 30 days", scans_m, f"{_pct(scans_m, m['visit'])} of visitors", hi=True),
        _tile("PDF reports · 30 days", m["pdf"], f"{_pct(m['pdf'], scans_m)} of scans"),
    ])

    peak = max([v["visit"] for _, v in s["daily"]] + [1])
    daily = "".join(
        f"<tr><td>{datetime.strptime(day, '%Y-%m-%d').strftime('%a %d %b')}</td><td><span class='bar' style='width:{round(60 * v['visit'] / peak)}px'></span>{v['visit']}</td>"
        f"<td>{v['scan'] + v['cached']}</td><td>{v['pdf']}</td></tr>" for day, v in s["daily"])

    srcs = "".join(
        f"<tr><td class='src'>{escape(src)}</td><td>{v['visit']}</td><td>{v['scan'] + v['cached']}</td>"
        f"<td>{_pct(v['scan'] + v['cached'], v['visit'])}</td><td>{v['pdf']}</td></tr>" for src, v in s["sources"]
    ) or "<tr><td colspan='5'>No traffic yet.</td></tr>"

    grades = "".join(
        f"<div class='g' style='color:{GRADE_COL[g]}'>{g}<i>{s['grades'].get(g, 0)}</i></div>" for g in "ABCDF")

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>Scorecard stats — Maypen</title><link rel="icon" type="image/svg+xml" href="/static/brand/maypen-mark.svg">
<link rel="stylesheet" href="/static/brand/brand.css"><style>{CSS}</style></head><body><div class="wrap">
<header><img src="/static/brand/maypen-mark.svg" alt=""><img src="/static/brand/maypen-wordmark.png" alt="maypen"></header>
<div class="k">$ scorecard --stats</div><h1>Scorecard traffic</h1>
<div class="sub">Anonymous counts, UTC days · v{escape(version)}</div>
<div class="k">// overview</div><div class="tiles">{tiles}</div>
<div class="k">// where people come from · 30 days</div>
<table><tr><th>source</th><th>visitors</th><th>scans</th><th>scan rate</th><th>PDFs</th></tr>{srcs}</table>
<div class="k">// last 14 days</div>
<table><tr><th>day</th><th>visitors</th><th>scans</th><th>PDFs</th></tr>{daily}</table>
<div class="k">// grades handed out · 30 days</div><div class="grades">{grades}</div>
<p class="note">Tag ad links so they show up as their own source, e.g.
<code>https://scorecard.maypencs.net/?utm_source=facebook</code>.
Visitors are counted once per browser tab session. No IPs, domains or identities are stored for these counts.</p>
</div></body></html>"""
