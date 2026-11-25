"""Turn findings into category scores, an overall grade and a prioritised remediation plan."""
from __future__ import annotations

from .models import CATEGORIES, SEVERITY_ORDER, Finding, PASS, WARN, FAIL

VALUE = {PASS: 1.0, WARN: 0.5, FAIL: 0.0}
GRADES = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F")]
# A critical failure caps the overall score so a domain can't look healthy with, say, an expired cert.
CRITICAL_CAP = 69


def grade_for(score: int) -> str:
    return next(g for cut, g in GRADES if score >= cut)


def score(findings: list[Finding]) -> dict:
    cats = {}
    total_w = total = 0.0
    for key, (label, cat_weight) in CATEGORIES.items():
        scored = [f for f in findings if f.category == key and f.status in VALUE and f.weight > 0]
        if not scored:
            cats[key] = {"label": label, "score": None, "grade": None, "counts": {}}
            continue
        w = sum(f.weight for f in scored)
        s = sum(f.weight * VALUE[f.status] for f in scored) / w * 100
        counts = {st: sum(1 for f in scored if f.status == st) for st in (PASS, WARN, FAIL)}
        cats[key] = {"label": label, "score": round(s), "grade": grade_for(round(s)), "counts": counts}
        total += s * cat_weight
        total_w += cat_weight
    overall = round(total / total_w) if total_w else 0
    critical = [f for f in findings if f.status == FAIL and f.severity == "critical"]
    capped = bool(critical) and overall > CRITICAL_CAP
    if capped:
        overall = CRITICAL_CAP
    return {"score": overall, "grade": grade_for(overall), "categories": cats,
            "capped_by": [f.id for f in critical] if capped else []}


def remediation_plan(findings: list[Finding]) -> list[dict]:
    todo = [f for f in findings if f.status in (FAIL, WARN) and (f.owner_fix or f.tech_fix)]
    todo.sort(key=lambda f: (0 if f.status == FAIL else 1, SEVERITY_ORDER.get(f.severity, 9), -f.weight))
    return [{"priority": i + 1, "id": f.id, "title": f.title, "status": f.status, "severity": f.severity,
             "owner_fix": f.owner_fix or f.tech_fix, "tech_fix": f.tech_fix or f.owner_fix}
            for i, f in enumerate(todo)]
