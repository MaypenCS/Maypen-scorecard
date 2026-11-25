"""PDF report: page 1 is the owner summary, following pages are the technical checklist."""
from __future__ import annotations

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Circle, Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

NAVY = colors.HexColor("#0B1526")
NAVY_2 = colors.HexColor("#15233B")
LIME = colors.HexColor("#B6FF3B")
INK = colors.HexColor("#1B2333")
MUTED = colors.HexColor("#5B667A")
RULE = colors.HexColor("#DDE3EC")
STATUS_COL = {"pass": colors.HexColor("#2E9E5B"), "warn": colors.HexColor("#D08A00"),
              "fail": colors.HexColor("#D23B3B"), "info": colors.HexColor("#5B667A"), "error": colors.HexColor("#5B667A")}
GRADE_COL = {"A": "#2E9E5B", "B": "#6BAF2E", "C": "#D08A00", "D": "#E0661B", "F": "#D23B3B"}
STATUS_LABEL = {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "info": "INFO", "error": "N/A"}

W, H = letter
M = 0.6 * inch

S = {
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=15, leading=19, textColor=INK, spaceAfter=6),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=11.5, leading=15, textColor=INK, spaceBefore=10, spaceAfter=5),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=10.5, leading=14, textColor=INK),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8.5, leading=11, textColor=MUTED),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.5, leading=11, textColor=INK),
    "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=INK),
    **{f"st_{k}": ParagraphStyle(f"st_{k}", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=v)
       for k, v in STATUS_COL.items()},
    "fixn": ParagraphStyle("fixn", fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=NAVY, alignment=TA_CENTER),
}


def _p(text: str, style: str = "body") -> Paragraph:
    return Paragraph(escape(text or ""), S[style])


def _chrome(scan: dict):
    def draw(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, H - 0.95 * inch, W, 0.95 * inch, stroke=0, fill=1)
        canvas.setFillColor(LIME)
        canvas.rect(0, H - 0.95 * inch, W, 3, stroke=0, fill=1)
        canvas.setFont("Helvetica-Bold", 22)
        canvas.drawString(M, H - 0.52 * inch, "maypen")
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.white)
        canvas.drawString(M + 1, H - 0.70 * inch, "C Y B E R S E C U R I T Y")
        canvas.setFont("Helvetica-Bold", 11)
        canvas.drawRightString(W - M, H - 0.48 * inch, "Security Scorecard")
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(colors.HexColor("#C9D3E3"))
        when = scan["scanned_at"][:10]
        canvas.drawRightString(W - M, H - 0.68 * inch, f"{scan['domain']}  ·  {when}")
        canvas.setStrokeColor(RULE)
        canvas.line(M, 0.62 * inch, W - M, 0.62 * inch)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(M, 0.46 * inch, "Passive external check of public DNS, email and website settings only. "
                                          "Not a penetration test and not a guarantee against breaches.")
        canvas.drawString(M, 0.32 * inch, "Maypen Cybersecurity  ·  @MaypenCS  ·  maypencs.net")
        canvas.drawRightString(W - M, 0.32 * inch, f"page {doc.page}")
        canvas.restoreState()
    return draw


def _grade_badge(scan: dict) -> Drawing:
    d = Drawing(1.7 * inch, 1.7 * inch)
    c = colors.HexColor(GRADE_COL[scan["grade"]])
    cx = cy = 0.85 * inch
    d.add(Circle(cx, cy, 0.8 * inch, fillColor=NAVY, strokeColor=c, strokeWidth=5))
    d.add(String(cx, cy - 6, scan["grade"], fontName="Helvetica-Bold", fontSize=48, fillColor=LIME, textAnchor="middle"))
    d.add(String(cx, cy - 32, f"{scan['score']} / 100", fontName="Helvetica", fontSize=10, fillColor=colors.white, textAnchor="middle"))
    return d


def _bar(score: int | None, width: float = 2.6 * inch) -> Drawing:
    d = Drawing(width, 12)
    d.add(Rect(0, 2, width, 8, fillColor=colors.HexColor("#EEF2F7"), strokeColor=None))
    if score is not None:
        col = colors.HexColor(GRADE_COL[next(g for cut, g in [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F")] if score >= cut)])
        d.add(Rect(0, 2, max(2, width * score / 100), 8, fillColor=col, strokeColor=None))
    return d


def _summary_text(scan: dict) -> str:
    fails = sum(1 for f in scan["findings"] if f["status"] == "fail")
    warns = sum(1 for f in scan["findings"] if f["status"] == "warn")
    g = scan["grade"]
    lead = {"A": "Strong public security posture.", "B": "Good overall, with a few gaps worth closing.",
            "C": "Several important protections are missing.", "D": "Significant gaps that attackers commonly exploit.",
            "F": "Urgent: key protections are missing or broken."}[g]
    txt = f"{lead} We found {fails} issue{'s' if fails != 1 else ''} to fix and {warns} improvement{'s' if warns != 1 else ''} to consider."
    if scan.get("capped_by"):
        txt += " The grade is capped because of a critical issue."
    return txt


def build_pdf(scan: dict) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, leftMargin=M, rightMargin=M, topMargin=1.2 * inch,
                            bottomMargin=0.85 * inch, title=f"Security Scorecard — {scan['domain']}",
                            author="Maypen Cybersecurity")
    story = []

    # ---- Page 1: owner summary ----
    cat_rows = []
    for c in scan["categories"].values():
        sc = c["score"]
        cat_rows.append([_p(c["label"], "cellb"), _bar(sc), _p("—" if sc is None else f"{sc}  ({c['grade']})", "cell")])
    cats = Table(cat_rows, colWidths=[1.45 * inch, 2.75 * inch, 0.75 * inch])
    cats.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    right = [_p(f"Results for {scan['domain']}", "h1"), _p(_summary_text(scan)), Spacer(1, 8), cats]
    top = Table([[_grade_badge(scan), right]], colWidths=[1.95 * inch, None])
    top.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (0, 0), 0)]))
    story += [top, Spacer(1, 10), _p("Your priority fixes", "h2")]

    plan = scan["plan"][:6]
    if plan:
        rows = []
        for item in plan:
            pill = _p(STATUS_LABEL[item["status"]], f"st_{item['status']}")
            rows.append([Paragraph(str(item["priority"]), S["fixn"]),
                         [_p(item["title"], "cellb"), _p(item["owner_fix"], "cell")], pill])
        t = Table(rows, colWidths=[0.35 * inch, None, 0.55 * inch])
        style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -2), 0.5, RULE),
                 ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                 ("BACKGROUND", (0, 0), (0, -1), LIME)]
        t.setStyle(TableStyle(style))
        story.append(t)
        if len(scan["plan"]) > 6:
            story.append(Spacer(1, 4))
            story.append(_p(f"+ {len(scan['plan']) - 6} more items in the technical checklist.", "small"))
    else:
        story.append(_p("Nothing urgent — every scored check passed. Keep monitoring for changes."))

    story += [Spacer(1, 12), _p("What this scan covers", "h2"),
              _p("Email anti-spoofing (SPF, DKIM, DMARC), website encryption and certificates, browser security headers, "
                 "DNS and domain registration health, and hostnames visible in public certificate logs. Everything was read "
                 "from public sources the same way any visitor or email server would see it — nothing was attacked or logged into."),
              Spacer(1, 8),
              _p("Want this checked every month, with an alert when something changes? Ask about Maypen monitoring — admin@maypencs.net", "small")]

    # ---- Page 2+: technical checklist ----
    story += [PageBreak(), _p("Technical checklist", "h1"),
              _p("For your IT provider. Items are grouped by category; FAIL and WARN rows include the specific fix.", "small"),
              Spacer(1, 6)]
    for key, c in scan["categories"].items():
        items = [f for f in scan["findings"] if f["category"] == key]
        if not items:
            continue
        rows = [[_p("Status", "cellb"), _p("Check", "cellb"), _p("Finding / fix", "cellb")]]
        style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEF2F7")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE), ("TOPPADDING", (0, 0), (-1, -1), 4),
                 ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
        for f in items:
            body = [_p(f["detail"], "cell")]
            if f["status"] in ("fail", "warn") and f["tech_fix"]:
                body.append(Paragraph("<b>Fix:</b> " + escape(f["tech_fix"]), S["cell"]))
            rows.append([_p(STATUS_LABEL[f["status"]], f"st_{f['status']}"), _p(f["title"], "cell"), body])
        t = Table(rows, colWidths=[0.55 * inch, 1.7 * inch, None], repeatRows=1)
        t.setStyle(TableStyle(style))
        head = f"{c['label']}" + (f" — {c['score']}/100" if c["score"] is not None else "")
        story += [KeepTogether([_p(head, "h2"), t]) if len(items) < 8 else _p(head, "h2")]
        if len(items) >= 8:
            story.append(t)

    story += [Spacer(1, 10), _p(f"Scan mode: passive · scanner v{scan['scanner_version']} · "
                                f"completed {scan['scanned_at']} UTC in {scan['duration_s']}s", "small")]

    chrome = _chrome(scan)
    doc.build(story, onFirstPage=chrome, onLaterPages=chrome)
    return buf.getvalue()
