(() => {
  const $ = (id) => document.getElementById(id);
  const GRADE = { A: "#3BD17A", B: "#8BD63B", C: "#FFB224", D: "#FF8A3D", F: "#FF5A5A" };
  const LABEL = { pass: "PASS", warn: "WARN", fail: "FAIL", info: "INFO", error: "N/A" };
  const STEPS = ["resolving DNS", "checking SPF / DKIM / DMARC", "inspecting TLS certificates",
                 "reading security headers", "querying registration data", "searching certificate logs", "scoring"];
  const gradeOf = (s) => (s >= 90 ? "A" : s >= 80 ? "B" : s >= 70 ? "C" : s >= 60 ? "D" : "F");

  function el(tag, attrs = {}, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") n.className = v; else if (k === "style") n.style.cssText = v; else n.setAttribute(k, v);
    }
    for (const k of kids) if (k != null) n.append(k);   // strings become text nodes — never innerHTML
    return n;
  }

  // Anonymous traffic source: utm_source if the link was tagged, else the referrer family.
  const SOURCE = (() => {
    const utm = new URLSearchParams(location.search).get("utm_source");
    if (utm) return utm;
    let ref = "";
    try { ref = document.referrer ? new URL(document.referrer).hostname : ""; } catch (_) {}
    if (!ref || ref === location.hostname) return "direct";
    for (const [k, v] of [["facebook", "facebook"], ["fb.", "facebook"], ["instagram", "instagram"], ["google", "google"],
                          ["bing", "bing"], ["duckduckgo", "duckduckgo"], ["linkedin", "linkedin"], ["t.co", "x"],
                          ["maypencs.net", "maypencs.net"], ["github", "github"]]) if (ref.includes(k)) return v;
    return "other-site";
  })();
  (() => {
    let seen = false;
    try { seen = sessionStorage.getItem("mp_seen") === "1"; sessionStorage.setItem("mp_seen", "1"); } catch (_) {}
    if (!seen) fetch("/api/hit", { method: "POST", headers: { "Content-Type": "application/json" },
                                   body: JSON.stringify({ kind: "visit", source: SOURCE }) }).catch(() => {});
  })();

  let ticker;
  function startSteps() {
    const box = $("steps"); box.replaceChildren();
    let i = 0;
    const add = () => { if (i < STEPS.length) box.append(el("div", {}, "> " + STEPS[i++] + " …")); };
    add(); ticker = setInterval(add, 1800);
  }

  async function run(domain) {
    $("err").textContent = "";
    $("go").disabled = true;
    $("results").style.display = "none";
    $("progress").style.display = "block";
    startSteps();
    try {
      const r = await fetch("/api/scan", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain, source: SOURCE }),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || `Scan failed (${r.status})`);
      render(data);
      history.replaceState(null, "", "#" + data.id);
    } catch (e) {
      $("err").textContent = e.message;
    } finally {
      clearInterval(ticker);
      $("go").disabled = false;
      $("progress").style.display = "none";
    }
  }

  function render(d) {
    $("grade").textContent = d.grade;
    $("score").textContent = `${d.score} / 100`;
    $("ring").style.setProperty("--g", GRADE[d.grade]);
    $("r-title").textContent = d.domain;
    const fails = d.findings.filter((f) => f.status === "fail").length;
    const warns = d.findings.filter((f) => f.status === "warn").length;
    $("r-sub").textContent = `${fails} issue${fails === 1 ? "" : "s"} to fix · ${warns} improvement${warns === 1 ? "" : "s"}` +
      (d.capped_by && d.capped_by.length ? " · grade capped by a critical issue" : "") +
      ` · scanned ${d.scanned_at.replace("T", " ").slice(0, 16)} UTC` + (d.cached ? " (recent result)" : "");

    $("cats").replaceChildren(...Object.values(d.categories).map((c) => {
      const s = c.score;
      return el("div", { class: "cat" }, c.label,
        el("div", { class: "bar" }, el("i", { style: `width:${s ?? 0}%;background:${s == null ? "transparent" : GRADE[gradeOf(s)]}` })),
        s == null ? "—" : String(s));
    }));

    $("pdf").href = `/api/scan/${d.id}/report.pdf?src=${encodeURIComponent(SOURCE)}`;

    const plan = d.plan.slice(0, 8);
    $("plan").replaceChildren(...(plan.length ? plan.map((p) =>
      el("li", {}, el("div", {}, el("b", {}, p.title), el("span", {}, p.owner_fix)))) :
      [el("li", {}, el("div", {}, el("b", {}, "Nothing urgent"), el("span", {}, "Every scored check passed.")))]));

    $("detail").replaceChildren(...Object.entries(d.categories).map(([key, c]) => {
      const items = d.findings.filter((f) => f.category === key);
      if (!items.length) return "";
      const det = el("details", key === "email" ? { open: "" } : {},
        el("summary", {}, c.label, el("em", {}, c.score == null ? "" : `${c.score}/100`)));
      for (const f of items) {
        const body = el("div", {}, el("b", {}, f.title), el("div", { class: "d" }, f.detail));
        if ((f.status === "fail" || f.status === "warn") && f.tech_fix) body.append(el("div", { class: "fix" }, f.tech_fix));
        else if (f.status === "info" && f.tech_fix) body.append(el("div", { class: "fix" }, "Next step: " + f.tech_fix));
        det.append(el("div", { class: "f" }, el("span", { class: "tag " + f.status }, LABEL[f.status]), body));
      }
      return det;
    }));
    $("results").style.display = "block";
    $("results").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  $("scan-form").addEventListener("submit", (e) => {
    e.preventDefault();
    if (!$("consent").checked) { $("err").textContent = "Please confirm you own or manage this domain, or have permission."; return; }
    const v = $("domain").value.trim();
    if (v) run(v);
  });
  $("again").addEventListener("click", () => {
    $("results").style.display = "none"; $("domain").value = ""; $("domain").focus();
    history.replaceState(null, "", location.pathname);
    window.scrollTo({ top: 0, behavior: "smooth" });
  });

  // Shareable result links: /#<scan id>
  const id = location.hash.slice(1);
  if (/^[0-9a-f]{32}$/.test(id)) {
    fetch(`/api/scan/${id}`).then((r) => (r.ok ? r.json() : null)).then((d) => d && render(d)).catch(() => {});
  }
})();
