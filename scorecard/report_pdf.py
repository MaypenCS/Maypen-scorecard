"""PDF report: page 1 is the owner summary, following pages are the technical checklist."""
from __future__ import annotations

from io import BytesIO
from xml.sax.saxutils import escape

from pathlib import Path

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

ASSETS = Path(__file__).parent / "assets"
FONTS = ASSETS / "fonts"

# Brand tokens (see brand/BRAND.md — source of truth is the Maypen cover image)
BG = colors.HexColor("#070B10")        # page/background near-black
SURFACE = colors.HexColor("#0B1219")   # logo tile / cards
BORDER = colors.HexColor("#1E2A36")
STEEL = colors.HexColor("#33424F")
LIME = colors.HexColor("#B6FF3B")
CYAN = colors.HexColor("#2DE2E6")
BRAND_INK = colors.HexColor("#E6EDF3")
BRAND_MUTED = colors.HexColor("#7D8B99")
# Print-side colours for the white body of the report
INK = colors.HexColor("#0B1219")
MUTED = colors.HexColor("#56626F")
RULE = colors.HexColor("#DCE2E8")
TINT = colors.HexColor("#F1F4F7")
STATUS_COL = {"pass": colors.HexColor("#2E9E5B"), "warn": colors.HexColor("#C98200"),
              "fail": colors.HexColor("#D23B3B"), "info": MUTED, "error": MUTED}
GRADE_COL = {"A": "#3BD17A", "B": "#8BD63B", "C": "#FFB224", "D": "#FF8A3D", "F": "#FF5A5A"}
STATUS_LABEL = {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "info": "INFO", "error": "N/A"}


def _register_fonts() -> tuple[str, str, str, str, str]:
    try:
        for name, file in (("SpaceGrotesk", "space-grotesk-latin-400-normal"),
                           ("SpaceGrotesk-Medium", "space-grotesk-latin-500-normal"),
                           ("SpaceGrotesk-Bold", "space-grotesk-latin-700-normal"),
                           ("JBMono", "jetbrains-mono-latin-400-normal"), ("JBMono-Medium", "jetbrains-mono-latin-500-normal")):
            if name not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont(name, str(FONTS / f"{file}.ttf")))
        return "SpaceGrotesk", "SpaceGrotesk-Bold", "SpaceGrotesk-Bold", "JBMono", "JBMono-Medium"
    except Exception:  # fonts missing: fall back to built-ins rather than fail the report
        return "Helvetica", "Helvetica-Bold", "Helvetica-Bold", "Courier", "Courier-Bold"


SANS, SANS_B, SANS_XB, MONO, MONO_M = _register_fonts()
_GLYPHS: set[int] | None = None


def _clean(text: str) -> str:
    """Swap characters the bundled Latin font subset lacks (e.g. arrows) for safe equivalents."""
    global _GLYPHS
    if _GLYPHS is None:
        try:
            _GLYPHS = set(pdfmetrics.getFont(SANS).face.charToGlyph.keys())
        except Exception:
            _GLYPHS = set()
    text = (text or "").replace("\u2192", "\u203a").replace("\u2190", "\u2039")
    if not _GLYPHS:
        return text
    return "".join(c if ord(c) < 128 or ord(c) in _GLYPHS else "?" for c in text)


W, H = letter
M = 0.6 * inch
BAND = 1.0 * inch

S = {
    "h1": ParagraphStyle("h1", fontName=SANS_XB, fontSize=16, leading=20, textColor=INK, spaceAfter=6),
    "h2": ParagraphStyle("h2", fontName=SANS_B, fontSize=11.5, leading=15, textColor=INK, spaceBefore=10, spaceAfter=5),
    "eyebrow": ParagraphStyle("eyebrow", fontName=MONO_M, fontSize=8.5, leading=11, textColor=colors.HexColor("#0E9C9F"), spaceAfter=2),
    "body": ParagraphStyle("body", fontName=SANS, fontSize=10, leading=14, textColor=INK),
    "small": ParagraphStyle("small", fontName=SANS, fontSize=8.5, leading=11, textColor=MUTED),
    "cell": ParagraphStyle("cell", fontName=SANS, fontSize=8.5, leading=11.5, textColor=INK),
    "cellb": ParagraphStyle("cellb", fontName=SANS_B, fontSize=8.5, leading=11.5, textColor=INK),
    **{f"st_{k}": ParagraphStyle(f"st_{k}", fontName=MONO_M, fontSize=8, leading=11, textColor=v)
       for k, v in STATUS_COL.items()},
    "fixn": ParagraphStyle("fixn", fontName=SANS_XB, fontSize=10.5, leading=14, textColor=BG, alignment=TA_CENTER),
}


def _p(text: str, style: str = "body") -> Paragraph:
    return Paragraph(escape(_clean(text)), S[style])


def _chrome(scan: dict):
    mark = ASSETS / "maypen-mark-512.png"
    word = ASSETS / "maypen-wordmark.png"

    def draw(canvas, doc):
        canvas.saveState()
        # Header band — brand backdrop with the real logo files
        canvas.setFillColor(BG)
        canvas.rect(0, H - BAND, W, BAND, stroke=0, fill=1)
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.6)
        canvas.line(0, H - BAND, W, H - BAND)
        lh = 0.62 * inch
        y = H - BAND + (BAND - lh) / 2
        if mark.exists() and word.exists():
            canvas.drawImage(str(mark), M, y, lh, lh, mask="auto")
            wh = lh * 0.74
            canvas.drawImage(str(word), M + lh + 0.16 * inch, y + (lh - wh) / 2 + 1, wh * 412 / 142, wh, mask="auto")
        canvas.setFont(SANS_B, 12)
        canvas.setFillColor(BRAND_INK)
        canvas.drawRightString(W - M, H - 0.45 * inch, "Security Scorecard")
        canvas.setFont(MONO, 8.5)
        canvas.setFillColor(CYAN)
        canvas.drawRightString(W - M, H - 0.64 * inch, f"$ {scan['domain']} \u00b7 {scan['scanned_at'][:10]}")
        # Footer
        canvas.setStrokeColor(RULE)
        canvas.line(M, 0.62 * inch, W - M, 0.62 * inch)
        canvas.setFont(SANS, 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(M, 0.46 * inch, "Passive external check of public DNS, email and website settings only. "
                                          "Not a penetration test and not a guarantee against breaches.")
        canvas.setFont(MONO, 7.5)
        canvas.drawString(M, 0.32 * inch, "$ think like an attacker. build the defense.   @MaypenCS \u00b7 maypencs.net")
        canvas.drawRightString(W - M, 0.32 * inch, f"page {doc.page}")
        canvas.restoreState()
    return draw


def _grade_badge(scan: dict) -> Drawing:
    """Grade shown on a tile styled like the Maypen logo tile."""
    s = 1.6 * inch
    d = Drawing(s + 4, s + 4)
    c = colors.HexColor(GRADE_COL[scan["grade"]])
    d.add(Rect(2, 2, s, s, rx=0.34 * inch, ry=0.34 * inch, fillColor=SURFACE, strokeColor=BORDER, strokeWidth=1.5))
    d.add(Rect(2 + s * 0.33, 2 + s * 0.80, s * 0.34, s * 0.075, rx=2, ry=2, fillColor=STEEL, strokeColor=None))
    d.add(String(2 + s / 2, 2 + s * 0.36, scan["grade"], fontName=SANS_XB, fontSize=52, fillColor=LIME, textAnchor="middle"))
    d.add(Rect(2 + s * 0.2, 2 + s * 0.2, s * 0.6, 3, fillColor=c, strokeColor=None))
    d.add(String(2 + s / 2, 2 + s * 0.09, f"{scan['score']} / 100", fontName=MONO, fontSize=9, fillColor=BRAND_MUTED, textAnchor="middle"))
    return d


def _bar(score: int | None, width: float = 2.6 * inch) -> Drawing:
    d = Drawing(width, 12)
    d.add(Rect(0, 2, width, 8, fillColor=TINT, strokeColor=None))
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


def _pq_summary(scan: dict) -> list:
    """Short owner-level line about post-quantum readiness (informational, not graded)."""
    pq = next((f for f in scan["findings"] if f["id"] == "pq_kex"), None)
    if not pq or not pq.get("data", {}).get("summary"):
        return []
    d = pq["data"]
    bits = [d["summary"]]
    tech = ", ".join(x for x in (d.get("tls_version"), d.get("group") and f"key exchange {d['group']}",
                                  d.get("cert_signature") and f"certificate {d['cert_signature']}") if x)
    if tech:
        bits.append(f"({tech}.)")
    bits.append("Informational: this does not affect your grade.")
    return [Spacer(1, 6), _p("Post-quantum readiness", "h2"), _p(" ".join(bits))]


def build_pdf(scan: dict) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, leftMargin=M, rightMargin=M, topMargin=1.3 * inch,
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
    right = [_p("$ scorecard --passive", "eyebrow"), _p(f"Results for {scan['domain']}", "h1"), _p(_summary_text(scan)), Spacer(1, 8), cats]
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
                 ("BACKGROUND", (0, 0), (0, -1), LIME), ("TEXTCOLOR", (0, 0), (0, -1), BG)]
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
              *_pq_summary(scan),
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
        style = [("BACKGROUND", (0, 0), (-1, 0), TINT), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE), ("TOPPADDING", (0, 0), (-1, -1), 4),
                 ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
        for f in items:
            body = [_p(f["detail"], "cell")]
            if f["status"] in ("fail", "warn") and f["tech_fix"]:
                body.append(Paragraph(f'<font name="{SANS_B}" color="#0E7F82">Fix \u203a</font> ' + escape(_clean(f["tech_fix"])), S["cell"]))
            if f["status"] == "info" and f["tech_fix"]:
                body.append(Paragraph(f'<font name="{SANS_B}" color="#0E7F82">Next step ›</font> ' + escape(_clean(f["tech_fix"])), S["cell"]))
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
