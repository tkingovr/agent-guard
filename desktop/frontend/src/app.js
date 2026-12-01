// AgentGuard desktop UI. Report content comes from scanned files and must be
// treated as hostile: build DOM nodes and set textContent only — never
// innerHTML with report data.
"use strict";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

function backend() {
  if (!window.go || !window.go.main || !window.go.main.App) {
    throw new Error("Backend not available. Run the app with `wails dev` or a built binary.");
  }
  return window.go.main.App;
}

function el(tag, opts = {}, ...children) {
  const node = document.createElement(tag);
  if (opts.class) node.className = opts.class;
  if (opts.text !== undefined) node.textContent = String(opts.text);
  if (opts.title) node.title = opts.title;
  for (const c of children) if (c) node.appendChild(c);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

// ---------------------------------------------------------------- navigation

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + btn.dataset.view));
    if (btn.dataset.view === "rules") loadRules();
  });
});

// ------------------------------------------------------------------ actions

const machineOut = document.getElementById("machine-result");
const repoOut = document.getElementById("repo-result");

document.getElementById("run-discover").addEventListener("click", async (e) => {
  await runScan(e.currentTarget, machineOut, () => backend().Discover());
});

document.getElementById("run-preflight").addEventListener("click", async (e) => {
  let dir;
  try {
    dir = await backend().ChooseRepository();
  } catch (err) {
    renderError(repoOut, err);
    return;
  }
  if (!dir) return;
  await runScan(e.currentTarget, repoOut, () => backend().Preflight(dir));
});

async function runScan(button, out, fn) {
  button.disabled = true;
  const label = button.textContent;
  button.textContent = "Scanning…";
  clear(out);
  out.appendChild(el("div", { class: "empty", text: "Scanning…" }));
  try {
    const report = await fn();
    renderReport(out, report);
  } catch (err) {
    renderError(out, err);
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}

function renderError(out, err) {
  clear(out);
  out.appendChild(el("div", { class: "error", text: String(err && err.message ? err.message : err) }));
}

// ------------------------------------------------------------------ rendering

function renderReport(out, report) {
  clear(out);
  const findings = report.findings || [];
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  findings.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });

  // Summary bar
  const summary = el("div", { class: "summary" });
  summary.appendChild(el("div", { class: "summary-target" },
    el("div", { class: "label", text: report.kind === "discover" ? "Scanned" : "Repository" }),
    el("div", { class: "value mono", text: report.target }),
    el("div", { class: "muted small", text: `${report.files_scanned} agent files scanned` })));
  const chips = el("div", { class: "chips" });
  SEVERITIES.forEach((s) => {
    chips.appendChild(el("div", { class: `chip sev-${s}` + (counts[s] ? "" : " zero") },
      el("span", { class: "chip-count", text: counts[s] }),
      el("span", { class: "chip-label", text: s })));
  });
  summary.appendChild(chips);
  const exp = el("div", { class: "export" });
  ["json", "sarif"].forEach((fmt) => {
    const b = el("button", { class: "ghost", text: "Export " + fmt.toUpperCase() });
    b.addEventListener("click", async () => {
      try { await backend().ExportReport(report, fmt); } catch (err) { alertInline(out, err); }
    });
    exp.appendChild(b);
  });
  summary.appendChild(exp);
  out.appendChild(summary);

  // Inventory (discover and preflight MCP list)
  const inv = report.inventory;
  if (inv) out.appendChild(renderInventory(inv, report.kind));

  // Findings
  const section = el("section", { class: "block" }, el("h2", { text: `Findings (${findings.length})` }));
  if (!findings.length) {
    section.appendChild(el("div", { class: "empty good", text: "No findings. Nothing in the scanned agent files matched a check." }));
  }
  findings.forEach((f) => section.appendChild(renderFinding(f)));
  out.appendChild(section);
}

function renderFinding(f) {
  const card = el("details", { class: `finding sev-${f.severity}` });
  const where = f.line ? `${f.file}:${f.line}` : f.file;
  card.appendChild(el("summary", {},
    el("span", { class: `sev-badge sev-${f.severity}`, text: f.severity }),
    el("span", { class: "rule-id mono", text: f.rule_id }),
    el("span", { class: "finding-title", text: f.title }),
    el("span", { class: "finding-where mono", text: where, title: where })));
  const body = el("div", { class: "finding-body" });
  if (f.evidence) body.appendChild(el("pre", { class: "evidence mono", text: f.evidence }));
  body.appendChild(el("p", { text: f.description }));
  if (f.remediation) body.appendChild(el("p", { class: "fix" }, el("strong", { text: "Fix: " }), document.createTextNode(f.remediation)));
  card.appendChild(body);
  card.open = f.severity === "critical";
  return card;
}

function table(headers, rows) {
  const t = el("table");
  const thead = el("thead");
  const hr = el("tr");
  headers.forEach((h) => hr.appendChild(el("th", { text: h })));
  thead.appendChild(hr);
  t.appendChild(thead);
  const tb = el("tbody");
  rows.forEach((r) => {
    const tr = el("tr");
    r.forEach((c, i) => tr.appendChild(el("td", { class: i > 0 ? "mono" : "", text: c })));
    tb.appendChild(tr);
  });
  t.appendChild(tb);
  return t;
}

function renderInventory(inv, kind) {
  const wrap = el("section", { class: "block inventory" });
  if (kind === "discover") {
    const agents = inv.agents || [];
    wrap.appendChild(el("h2", { text: `Agents (${agents.length})` }));
    if (!agents.length) wrap.appendChild(el("div", { class: "empty", text: "No agent configuration found for this user." }));
    else wrap.appendChild(table(["Agent", "Configuration"], agents.map((a) => [a.name, (a.config_files || []).join("\n")])));
  }
  const servers = inv.mcp_servers || [];
  if (servers.length || kind === "discover") {
    wrap.appendChild(el("h2", { text: `MCP servers (${servers.length})` }));
    if (servers.length) {
      wrap.appendChild(table(["Name", "Transport", "Command / URL", "Declared in"], servers.map((s) => [
        s.name + (s.scope ? ` (${s.scope})` : ""),
        s.transport,
        s.url || [s.command].concat(s.args || []).join(" "),
        s.source,
      ])));
    }
  }
  const skills = inv.skills || [];
  if (kind === "discover") {
    wrap.appendChild(el("h2", { text: `Skills (${skills.length})` }));
    if (skills.length) {
      wrap.appendChild(table(["Skill", "Agent", "Path", "Scripts"], skills.map((s) => [
        s.name, s.agent, s.path, s.has_scripts ? "yes" : "no",
      ])));
    }
  }
  return wrap;
}

function alertInline(out, err) {
  out.insertBefore(el("div", { class: "error", text: String(err && err.message ? err.message : err) }), out.firstChild);
}

let rulesLoaded = false;
async function loadRules() {
  if (rulesLoaded) return;
  const out = document.getElementById("rules-result");
  try {
    const rules = await backend().Rules();
    clear(out);
    const t = el("table", { class: "rules" });
    const hr = el("tr");
    ["ID", "Severity", "Category", "Title", "Applies to"].forEach((h) => hr.appendChild(el("th", { text: h })));
    t.appendChild(el("thead", {}, hr));
    const tb = el("tbody");
    rules.forEach((r) => {
      const tr = el("tr");
      tr.appendChild(el("td", { class: "mono", text: r.id }));
      tr.appendChild(el("td", {}, el("span", { class: `sev-badge sev-${r.severity}`, text: r.severity })));
      tr.appendChild(el("td", { text: r.category }));
      tr.appendChild(el("td", { text: r.title, title: r.description }));
      tr.appendChild(el("td", { class: "muted small", text: (r.targets || []).join(", ") }));
      tb.appendChild(tr);
    });
    t.appendChild(tb);
    out.appendChild(t);
    rulesLoaded = true;
  } catch (err) {
    renderError(out, err);
  }
}
