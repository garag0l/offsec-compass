"use strict";
// offsec-compass console. Runs @garag0l's standard-library tools in-browser via
// Pyodide; input never leaves the page. Rich result rendering, a saved workspace,
// tool chaining, and instant JS utilities.

/* ============================ helpers ============================ */
const $ = s => document.querySelector(s);
const el = (t, cls, html) => { const e = document.createElement(t); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; };
const esc = s => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
function copy(text, note) { navigator.clipboard?.writeText(text).then(() => toast(note || "copied")).catch(() => toast("copy blocked")); }
let toastT;
function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("show"); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove("show"), 1400); }
const nowTs = () => new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

/* ============================ tool registry ============================ */
// mode: local (Pyodide) | claude (prompt) ; kind: string | file ; json: run with --json and render structured
const TOOLS = {
  jwt:  { name: "jwt-security-tester", repo: "https://github.com/garag0l/jwt-security-tester",
          blurb: "Flags alg:none, weak HMAC secrets, kid/jku injection, bad expiry and payload leaks.",
          run: { mode: "local", kind: "string", module: "jwt_check", json: true, args: v => [v.trim().replace(/^Bearer\s+/i, ""), "--json"] }, render: renderJwt,
          sample: { label: "alg:none token", value: "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0Iiwicm9sZSI6ImFkbWluIn0." } },
  cvss: { name: "pentest-finding-writer", repo: "https://github.com/garag0l/pentest-finding-writer",
          blurb: "Computes the CVSS 3.1 base score from a vector.",
          run: { mode: "local", kind: "string", module: "cvss", json: true, args: v => [v.trim(), "--json"] }, render: renderCvss,
          sample: { label: "CVSS vector", value: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" } },
  sigma:{ name: "sigma-rule-writer", repo: "https://github.com/garag0l/sigma-rule-writer",
          blurb: "Turns a plain-English detection idea into a valid Sigma rule.",
          run: { mode: "local", kind: "string", module: "sigma_from_text", json: false, args: v => [v.trim()] }, render: renderSigma,
          sample: { label: "detection idea", value: "powershell with -enc encoded command spawning from winword.exe" } },
  api:  { name: "api-security-test-planner", repo: "https://github.com/garag0l/api-security-test-planner",
          blurb: "Inventories an OpenAPI/Swagger spec and flags endpoints against the OWASP API Top 10.",
          run: { mode: "local", kind: "file", module: "parse_openapi", json: true, file: "spec", needsYaml: true, args: p => [p, "--json"] }, render: renderApi,
          chain: { to: "apiplan", label: "Full test plan (Claude)" },
          sample: { label: "tiny OpenAPI", value: '{"openapi":"3.0.0","info":{"title":"demo"},"security":[{"b":[]}],"paths":{"/invoices/{id}":{"get":{"parameters":[{"name":"id","in":"path"}]}},"/login":{"post":{"security":[]}},"/import":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"source_url":{"type":"string"}}}}}}}}}}' } },
  iam:  { name: "iam-privesc-finder", repo: "https://github.com/garag0l/iam-privesc-finder",
          blurb: "Finds AWS IAM privilege-escalation paths in an account-authorization snapshot.",
          run: { mode: "local", kind: "file", module: "iam_privesc", json: false, file: "gaad.json", args: p => [p] }, render: renderText,
          chain: { to: "finding", label: "Write up as finding (Claude)" },
          cmd: "aws iam get-account-authorization-details > gaad.json   # read-only",
          sample: { label: "empty snapshot", value: '{"UserDetailList":[],"GroupDetailList":[],"RoleDetailList":[],"Policies":[]}' } },
  nmap: { name: "nmap-recon-triage", repo: "https://github.com/garag0l/nmap-recon-triage",
          blurb: "Triages an nmap XML into a ranked, exploit-aware list of next moves.",
          run: { mode: "local", kind: "file", module: "nmap_triage", json: true, file: "scan.xml", args: p => [p, "--json"] }, render: renderNmap,
          chain: { to: "finding", label: "Write up as finding (Claude)" },
          cmd: "nmap -sV -oX scan.xml <authorized-target>",
          sample: { label: "one-host scan", value: '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.7" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.4"/></port><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port></ports></host></nmaprun>' } },
  lint: { name: "pentest-finding-writer", repo: "https://github.com/garag0l/pentest-finding-writer",
          blurb: "Lints a written finding: score vs vector, missing sections, unredacted secrets, vague wording.",
          run: { mode: "local", kind: "file", module: "lint_finding", json: true, file: "finding.md", args: p => [p, "--json"] }, render: renderLint,
          sample: { label: "stub finding", value: "# SQL injection\n\n## Summary\nThe search box is vulnerable.\n\n## Impact\nHackers could potentially do bad things.\n\n## Steps to reproduce\n- put a quote in the box\n\n## Evidence\nTODO\n\n## Remediation\nSanitize all input.\n" } },
  finding: { name: "pentest-finding-writer", repo: "https://github.com/garag0l/pentest-finding-writer",
          blurb: "Turns raw testing notes into a client-ready finding with a computed CVSS score.",
          run: { mode: "claude" }, prompt: v => "Write this up as a finding:\n\n" + v },
  apiplan: { name: "api-security-test-planner", repo: "https://github.com/garag0l/api-security-test-planner",
          blurb: "Full OWASP API Top 10 test plan with an authorization matrix.",
          run: { mode: "claude" }, prompt: v => "Plan an API security test from this spec:\n\n" + v },
};
const EXTRA = {
  trustreach: { name: "trustreach", repo: "https://github.com/garag0l/trustreach", ui: "https://garag0l.github.io/trustreach/", desc: "AWS trust & blast-radius: IAM trust-policy drift, vendor reach, secret blast-radius, AgentCore IAM." },
  sourcepivot: { name: "source-pivot", repo: "https://github.com/garag0l/source-pivot", ui: "https://garag0l.github.io/source-pivot/", desc: "Links many AWS identities and accounts back to one attacker source across CloudTrail." },
  mcpsdk: { name: "mcp-sdk-audit", repo: "https://github.com/garag0l/mcp-sdk-audit", desc: "Finds MCP SDK versions with known advisories, and the code still exposed after upgrading." },
  semgrep: { name: "semgrep-rules-mcp", repo: "https://github.com/garag0l/semgrep-rules-mcp", desc: "Semgrep rules for MCP servers: tool poisoning, shell injection from tool args, SDK settings." },
  nuclei: { name: "nuclei-templates-mcp", repo: "https://github.com/garag0l/nuclei-templates-mcp", desc: "Nuclei templates for exposed MCP servers: unauth access, callable tools, CSRF, DNS rebinding." },
  issuer: { name: "mcp-issuer-check", repo: "https://github.com/garag0l/mcp-issuer-check", desc: "Shows which OAuth server your MCP clients send logins to, and alerts when it changes." },
  skillslock: { name: "skills-lock", repo: "https://github.com/garag0l/skills-lock", desc: "Pins SHA-256 hashes of your installed agent skills and flags tampering or drift." },
  phish: { name: "phish-triage", repo: "https://github.com/garag0l/phish-triage", desc: "Scores phishing signals in a raw email and pulls defanged IOCs." },
  palette: { name: "palette-kit", repo: "https://github.com/garag0l/palette-kit", desc: "A seed color or vibe into a WCAG-checked palette with CSS variables." },
};

/* ============================ type detection ============================ */
function detect(raw) {
  const v = raw.trim(); if (!v) return null;
  if (/^(Bearer\s+)?[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*$/.test(v)) return "jwt";
  if (/(^|\s)CVSS:3\.[01]\//.test(v) || /^AV:[NALP]\/AC:[LH]\/PR:[NLH]\/UI:[NR]\/S:[UC]\/C:[NLH]\/I:[NLH]\/A:[NLH]$/.test(v)) return "cvss";
  const head = v.slice(0, 400).toLowerCase();
  if (v[0] === "<") return "nmap";
  if (v[0] === "{" || v[0] === "[") {
    try { const j = JSON.parse(v); if (j && (j.UserDetailList || j.RoleDetailList || j.GroupDetailList)) return "iam"; if (j && (j.openapi || j.swagger || j.paths)) return "api"; } catch (e) {}
    if (/"userdetaillist"|"roledetaillist"/.test(head)) return "iam";
    if (/"openapi"|"swagger"|"paths"/.test(head)) return "api";
  }
  if (/^(openapi|swagger)\s*:/.test(head)) return "api";
  if (/^#{1,3}\s/m.test(v) && /##\s*(summary|impact|remediation|steps)/i.test(v)) return "lint";
  return "sigma";
}
const ORDER = ["jwt", "cvss", "nmap", "iam", "api", "lint", "sigma", "finding"];

/* ============================ Pyodide ============================ */
let pyReady = null, yamlLoaded = false;
const PY_SCRIPTS = ["jwt_check", "cvss", "sigma_from_text", "parse_openapi", "iam_privesc", "nmap_triage", "lint_finding"];
function setStat(t, cls) { $("#pystat").textContent = t; $("#pdot").className = "pdot" + (cls ? " " + cls : ""); const b = $("#boot"); if (b) b.hidden = cls !== "busy"; }
function loadScriptOnce(src) { return new Promise((res, rej) => { const s = document.createElement("script"); s.src = src; s.onload = res; s.onerror = rej; document.head.appendChild(s); }); }
async function boot() {
  if (pyReady) return pyReady;
  pyReady = (async () => {
    setStat("loading runtime", "busy");
    await loadScriptOnce("https://cdn.jsdelivr.net/pyodide/v0.26.2/full/pyodide.js");
    window.pyodide = await loadPyodide({ indexURL: "https://cdn.jsdelivr.net/pyodide/v0.26.2/full/" });
    setStat("loading tools", "busy");
    pyodide.FS.mkdirTree("/tools");
    const srcs = await Promise.all(PY_SCRIPTS.map(n => fetch("tools/" + n + ".py").then(r => { if (!r.ok) throw new Error("fetch " + n); return r.text(); })));
    PY_SCRIPTS.forEach((n, i) => pyodide.FS.writeFile("/tools/" + n + ".py", srcs[i], { encoding: "utf8" }));
    pyodide.runPython(`
import sys, io, contextlib, importlib
if "/tools" not in sys.path: sys.path.insert(0, "/tools")
def _run_tool(mod_name, argv):
    mod = importlib.import_module(mod_name)
    old = sys.argv
    sys.argv = [mod_name + ".py"] + [str(a) for a in argv]
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            try: mod.main()
            except SystemExit: pass
            except Exception as e: print("error: %s: %s" % (type(e).__name__, e))
    finally:
        sys.argv = old
    return buf.getvalue()
`);
    setStat("ready", "on");
    return pyodide;
  })();
  return pyReady;
}
async function ensureYaml() { if (!yamlLoaded) { setStat("loading yaml", "busy"); await pyodide.loadPackage("pyyaml"); yamlLoaded = true; setStat("ready", "on"); } }
async function runLocal(t, value) {
  await boot();
  if (t.run.needsYaml && value.trim()[0] !== "{" && value.trim()[0] !== "[") await ensureYaml();
  let argv;
  if (t.run.kind === "file") { pyodide.FS.writeFile("/tools/__" + t.run.file, value, { encoding: "utf8" }); argv = t.run.args("/tools/__" + t.run.file); }
  else argv = t.run.args(value);
  return pyodide.globals.get("_run_tool")(t.run.module, pyodide.toPy(argv));
}

/* ============================ structured renderers ============================ */
function sevClass(s) { s = (s || "").toLowerCase(); return ["critical", "high", "medium", "low", "info", "ok"].includes(s) ? "sev-" + s : "sev-info"; }
function renderText(out) { return `<pre class="cli">${esc(out)}</pre>`; }
function findingRow(sev, sig, det) { return `<div class="finding f-${sevClass(sev).slice(4)}"><span class="sev ${sevClass(sev)}">${esc((sev || "").toUpperCase())}</span><div class="fb"><div class="fsig">${esc(sig)}</div>${det ? `<div class="fdet">${esc(det)}</div>` : ""}</div></div>`; }
const JWT_TITLES = { "alg-none": "The token has no signature (alg is none)", "weak-secret": "The signing secret is guessable", "empty-signature": "The signature is empty",
  "kid-injection": "The kid header looks injectable", "jku-header": "The jku header points to a key URL", "x5u-header": "The x5u header points to a key URL",
  "no-exp": "The token never expires", "expired": "The token has expired", "not-yet-valid": "The token is not valid yet", "payload-leak": "The payload exposes sensitive fields",
  "no-issues": "No obvious weaknesses", "not-a-jwt": "This does not look like a JWT", "bad-header": "The header could not be read", "opaque-payload": "The payload could not be read" };
function renderJwt(out) {
  let f; try { f = JSON.parse(out); } catch (e) { return renderText(out); }
  if (!Array.isArray(f)) return renderText(out);
  return f.map(x => findingRow(x.severity === "ok" ? "ok" : x.severity, JWT_TITLES[x.id] || x.id, x.detail)).join("") || "<div class='fdet'>No findings.</div>";
}
function renderLint(out) {
  let d; try { d = JSON.parse(out); } catch (e) { return renderText(out); }
  const map = { error: "high", warning: "medium", info: "info" };
  const items = (d.issues || []);
  if (!items.length) return `<div class="finding"><span class="sev sev-ok">OK</span><div class="fb"><div class="fsig">No issues found.</div></div></div>`;
  return items.map(i => findingRow(map[i.level] || i.level, (i.level || "").toUpperCase() + "  ·  line " + i.line, i.message)).join("");
}
function renderPhish(out) {
  let d; try { d = JSON.parse(out); } catch (e) { return renderText(out); }
  const vc = d.verdict && /phish/.test(d.verdict) ? "v-bad" : /suspicious/.test(d.verdict || "") ? "v-warn" : "v-ok";
  let h = `<div class="verdict ${vc}"><span class="big">${esc(d.verdict || "")}</span><span class="score tnum">score ${esc(d.score)}/100</span></div>`;
  h += (d.findings || []).map(f => findingRow(f.severity, f.signal, f.evidence)).join("");
  const io = d.iocs || {}; const chip = a => (a || []).map(x => `<span class="ioc" data-copy="${esc(x)}">${esc(x)}</span>`).join("");
  h += `<div class="iocs">`;
  if (io.sender_domain) h += `<h5>sender domain</h5><div class="iocrow">${chip([io.sender_domain])}</div>`;
  if ((io.urls || []).length) h += `<h5>urls (defanged)</h5><div class="iocrow">${chip(io.urls)}</div>`;
  if ((io.ips || []).length) h += `<h5>originating ip</h5><div class="iocrow">${chip(io.ips)}</div>`;
  if ((io.attachments || []).length) h += `<h5>attachments</h5><div class="iocrow">${chip(io.attachments)}</div>`;
  h += `</div>`;
  return h;
}
function renderCvss(out) {
  let d; try { d = JSON.parse(out); } catch (e) { return renderText(out); }
  const col = { Critical: "var(--crit)", High: "var(--high)", Medium: "var(--med)", Low: "var(--low)", None: "var(--muted)" }[d.severity] || "var(--accent)";
  const pct = Math.round((d.score / 10) * 100);
  let h = `<div class="cvss"><div class="gauge" style="--gp:${pct};--gc:${col}"><div class="inner"><div class="n tnum">${esc(d.score)}</div><div class="s">${esc(d.severity)}</div></div></div><div class="metrics">`;
  for (const k of ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]) { const m = (d.metrics || {})[k]; if (m) h += `<span class="metric">${k} <b>${esc(m.value)}</b></span>`; }
  h += `</div></div>`;
  h += cvssBuilder(d.vector);
  return h;
}
const CVSS_OPTS = { AV: ["N", "A", "L", "P"], AC: ["L", "H"], PR: ["N", "L", "H"], UI: ["N", "R"], S: ["U", "C"], C: ["H", "L", "N"], I: ["H", "L", "N"], A: ["H", "L", "N"] };
const CVSS_LAB = { AV: "Attack Vector", AC: "Attack Complexity", PR: "Privileges Required", UI: "User Interaction", S: "Scope", C: "Confidentiality", I: "Integrity", A: "Availability" };
function parseVec(vec) { const o = {}; (vec || "").replace(/^CVSS:3\.[01]\//, "").split("/").forEach(p => { const [k, v] = p.split(":"); if (k) o[k] = v; }); return o; }
function cvssBuilder(vec) {
  const cur = parseVec(vec);
  let h = `<div class="builder" data-builder><div class="blab" style="margin-bottom:8px;color:var(--faint)">BUILDER — adjust a metric to recompute</div>`;
  for (const k of ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]) {
    h += `<div class="brow"><span class="blab">${k} · ${CVSS_LAB[k]}</span><span class="seg">` +
      CVSS_OPTS[k].map(o => `<button data-m="${k}" data-v="${o}" class="${cur[k] === o ? "on" : ""}">${o}</button>`).join("") + `</span></div>`;
  }
  h += `<div class="vecline" data-vec>CVSS:3.1/${["AV", "AC", "PR", "UI", "S", "C", "I", "A"].map(k => k + ":" + (cur[k] || "")).join("/")}</div></div>`;
  return h;
}
function renderApi(out) {
  let rows; try { rows = JSON.parse(out); } catch (e) { return renderText(out); }
  if (!Array.isArray(rows)) return renderText(out);
  const fc = { OBJ: "r", AUTH: "r", ADMIN: "r", PROP: "y", URL: "y", FLOW: "y", LIMIT: "b", FILE: "b", DEPR: "b" };
  const allFlags = [...new Set(rows.flatMap(r => r.flags || []))];
  let h = `<div class="apifilter">` + allFlags.map(f => `<span class="chip" data-flag="${f}">${f}</span>`).join("") + (allFlags.length ? `<span class="chip" data-flag="">all</span>` : "") + `</div>`;
  h += `<div class="apiwrap"><table class="api"><thead><tr><th data-sort="method">Method</th><th data-sort="path">Path</th><th>Auth</th><th data-sort="flags">Flags</th><th>Params</th><th>Body</th></tr></thead><tbody>`;
  h += rows.map(r => `<tr data-flags="${(r.flags || []).join(",")}"><td>${esc(r.method)}</td><td class="path">${esc(r.path)}</td><td>${esc(r.auth || "-")}</td><td>${(r.flags || []).map(f => `<span class="flag ${fc[f] || ""}">${f}</span>`).join("") || "-"}</td><td>${esc((r.params || []).join(", ") || "-")}</td><td>${esc((r.body || []).join(", ") || "-")}</td></tr>`).join("");
  h += `</tbody></table></div><div class="metric" style="margin-top:8px">${rows.length} operations</div>`;
  return h;
}
function renderNmap(out) {
  let d; try { d = JSON.parse(out); } catch (e) { return renderText(out); }
  const hosts = d.hosts || []; if (!hosts.length) return `<div class="fdet">No hosts with open ports in the scan.</div>`;
  return hosts.map(ho => {
    let h = `<div class="host"><div class="hh">${esc(ho.ip)}${ho.hostnames && ho.hostnames.length ? " · " + esc(ho.hostnames.join(", ")) : ""}${ho.os ? " · " + esc(ho.os) : ""}</div>`;
    (ho.ports || []).forEach(p => {
      h += `<div class="svc"><div class="st">${esc(p.port)}/${esc(p.proto)} ${esc(p.label || p.service || "")}${p.version ? " · " + esc(p.version) : ""}</div>`;
      (p.commands || []).forEach(c => { h += `<div class="cmd"><code>${esc(c)}</code><button class="copyc" data-copy="${esc(c)}">copy</button></div>`; });
      h += `</div>`;
    });
    return h + `</div>`;
  }).join("");
}
function renderSigma(out) {
  const hl = esc(out).replace(/^(\s*)([\w.-]+)(:)/gm, '$1<span class="k">$2</span>$3').replace(/(#.*)$/gm, '<span class="c">$1</span>');
  return `<pre class="yaml">${hl}</pre>`;
}

/* ============================ workspace ============================ */
const WS_KEY = "oc-workspace-v1";
let workspace = [];
function loadWs() { try { workspace = JSON.parse(localStorage.getItem(WS_KEY) || "[]"); } catch (e) { workspace = []; } }
function saveWs() { try { localStorage.setItem(WS_KEY, JSON.stringify(workspace.slice(0, 30))); } catch (e) {} }
function renderWs() {
  const host = $("#workspace"); host.innerHTML = "";
  $("#wscount").textContent = workspace.length ? workspace.length + (workspace.length === 1 ? " result" : " results") : "";
  if (!workspace.length) { host.appendChild(el("div", "ws-empty", "Nothing yet. Run something above and it lands here.")); return; }
  workspace.forEach(r => host.appendChild(resultCard(r)));
}
function resultCard(r) {
  const card = el("div", "result"); card.dataset.id = r.id;
  const tag = r.mode === "claude" ? '<span class="tag claude">with Claude</span>' : r.mode === "util" ? '<span class="tag util">util</span>' : '<span class="tag local">ran here</span>';
  const head = el("div", "rhead", `<span class="rname">${esc(r.toolName)}</span>${tag}<span class="ts tnum">${esc(r.ts)}</span><span class="spacer"></span>`);
  const actions = el("span", "", "");
  const rawBtn = el("button", "btn sm", "raw"); let rawOn = false;
  const body = el("div", "rbody"); body.innerHTML = r.html;
  rawBtn.onclick = () => { rawOn = !rawOn; body.innerHTML = rawOn ? `<pre class="cli">${esc(r.copyText)}</pre>` : r.html; rawBtn.textContent = rawOn ? "view" : "raw"; wireBody(body, r); };
  const copyBtn = el("button", "btn sm", "copy"); copyBtn.onclick = () => copy(r.copyText);
  const chain = TOOLS[r.toolId] && TOOLS[r.toolId].chain;
  if (chain) { const c = el("button", "btn sm", "→ " + chain.label.replace(" (Claude)", "")); c.onclick = () => runTool(chain.to, r.input, true); actions.appendChild(c); }
  const rm = el("button", "iconbtn", "✕"); rm.style.width = rm.style.height = "28px"; rm.title = "remove";
  rm.onclick = () => { workspace = workspace.filter(x => x.id !== r.id); saveWs(); renderWs(); };
  actions.appendChild(rawBtn); actions.appendChild(copyBtn); actions.appendChild(rm);
  head.appendChild(actions); card.appendChild(head); card.appendChild(body);
  wireBody(body, r);
  return card;
}
function wireBody(body, r) {
  body.querySelectorAll("[data-copy]").forEach(e => e.onclick = () => copy(e.dataset.copy, "copied: " + e.dataset.copy.slice(0, 40)));
  // CVSS builder live recompute
  const builder = body.querySelector("[data-builder]");
  if (builder) body.querySelectorAll(".seg button").forEach(b => b.onclick = async () => {
    builder.querySelectorAll(`.seg button[data-m="${b.dataset.m}"]`).forEach(x => x.classList.remove("on")); b.classList.add("on");
    const vec = "CVSS:3.1/" + ["AV", "AC", "PR", "UI", "S", "C", "I", "A"].map(k => { const on = builder.querySelector(`.seg button[data-m="${k}"].on`); return k + ":" + (on ? on.dataset.v : "N"); }).join("/");
    body.querySelector("[data-vec]").textContent = vec;
    try { const out = await runLocal(TOOLS.cvss, vec); const d = JSON.parse(out); const col = { Critical: "var(--crit)", High: "var(--high)", Medium: "var(--med)", Low: "var(--low)", None: "var(--muted)" }[d.severity] || "var(--accent)"; const g = body.querySelector(".gauge"); g.style.setProperty("--gp", Math.round(d.score / 10 * 100)); g.style.setProperty("--gc", col); g.querySelector(".n").textContent = d.score; g.querySelector(".s").textContent = d.severity; body.querySelectorAll(".metric").forEach((m, i) => { const k = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"][i]; if (k && d.metrics[k]) m.innerHTML = k + " <b>" + esc(d.metrics[k].value) + "</b>"; }); r.copyText = JSON.stringify(d, null, 2); } catch (e) {}
  });
  // API table sort + filter
  const table = body.querySelector("table.api");
  if (table) {
    table.querySelectorAll("th[data-sort]").forEach(th => th.onclick = () => {
      const key = th.dataset.sort, tb = table.querySelector("tbody"), rows = [...tb.rows];
      rows.sort((a, b) => a.cells[["method", "path", , "flags"].indexOf(key)].textContent.localeCompare(b.cells[["method", "path", , "flags"].indexOf(key)].textContent));
      rows.forEach(rr => tb.appendChild(rr));
    });
    body.querySelectorAll(".apifilter [data-flag]").forEach(c => c.onclick = () => {
      const f = c.dataset.flag;
      table.querySelectorAll("tbody tr").forEach(tr => { tr.hidden = f && !(tr.dataset.flags || "").split(",").includes(f); });
    });
  }
}
function addResult(rec) { workspace.unshift(rec); saveWs(); renderWs(); $("#workspace").scrollIntoView({ behavior: "smooth", block: "start" }); }

/* ============================ run ============================ */
function currentTool() { const ov = $("#override").value; return ov === "auto" ? detect($("#in").value) : ov; }
function refresh() {
  const id = currentTool(), has = $("#in").value.trim();
  $("#run").disabled = !has || !id;
  const d = $("#detect");
  $("#run").textContent = "Run";
  if (!has) { d.textContent = "Paste or attach input."; d.className = "detect"; return; }
  if (!id) { d.textContent = "Couldn't tell — pick a tool."; d.className = "detect"; return; }
  const t = TOOLS[id];
  if (t.run.mode === "claude") { d.innerHTML = "Needs Claude → <b>" + esc(t.name) + "</b>"; d.className = "detect claude"; $("#run").textContent = "Build prompt"; }
  else { d.innerHTML = ($("#override").value === "auto" ? "Detected " : "Forced ") + "→ <b>" + esc(t.name) + "</b>"; d.className = "detect"; $("#run").textContent = "Run"; }
}
async function runTool(id, value, fromChain) {
  const t = TOOLS[id]; if (!t) return;
  if (t.run.mode === "claude") {
    const text = t.prompt(value);
    addResult({ id: uid(), toolId: id, toolName: t.name, mode: "claude", ts: nowTs(), input: value, copyText: text, html: `<div class="fdet" style="margin-bottom:8px">Paste this into Claude with the <b>${esc(t.name)}</b> skill installed:</div><pre class="cli">${esc(text)}</pre>` });
    return;
  }
  const btn = $("#run"); if (!fromChain) { btn.disabled = true; btn.textContent = "running…"; }
  try {
    const out = await runLocal(t, value);
    let html; try { html = t.render ? t.render(out) : renderText(out); } catch (e) { html = renderText(out); }
    if (t.chain && t.run.mode === "local") html += `<div style="margin-top:12px;font-family:var(--mono);font-size:11px;color:var(--faint)">↳ chain: use “→ ${esc(t.chain.label.replace(" (Claude)", ""))}” on this card.</div>`;
    addResult({ id: uid(), toolId: id, toolName: t.name, mode: "local", ts: nowTs(), input: value, copyText: out, html });
  } catch (err) {
    addResult({ id: uid(), toolId: id, toolName: t.name, mode: "local", ts: nowTs(), input: value, copyText: String(err), html: `<pre class="cli">Runtime error: ${esc(err && err.message ? err.message : err)}\n\nIf the in-browser runtime was blocked (CDN), the tool still runs from its repo.</pre>` });
    setStat("error", "");
  } finally { if (!fromChain) { btn.disabled = false; refresh(); } }
}
function uid() { return Math.random().toString(36).slice(2, 9); }

/* ============================ instant JS utilities ============================ */
function utilResult(name, copyText, html) { addResult({ id: uid(), toolId: "_util", toolName: name, mode: "util", ts: nowTs(), input: "", copyText, html }); }
function b64encode(v) { try { utilResult("base64 encode", btoa(unescape(encodeURIComponent(v))), `<pre class="cli">${esc(btoa(unescape(encodeURIComponent(v))))}</pre>`); } catch (e) { toast("can't encode"); } }
function b64decode(v) { try { const d = decodeURIComponent(escape(atob(v.trim().replace(/\s+/g, "")))); utilResult("base64 decode", d, `<pre class="cli">${esc(d)}</pre>`); } catch (e) { toast("not valid base64"); } }
function jwtDecode(v) {
  const p = v.trim().replace(/^Bearer\s+/i, "").split("."); if (p.length < 2) return toast("not a JWT");
  const dec = s => { try { return JSON.parse(decodeURIComponent(escape(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4))))); } catch (e) { return "(unreadable)"; } };
  const h = dec(p[0]), pl = dec(p[1]);
  const txt = "header:\n" + JSON.stringify(h, null, 2) + "\n\npayload:\n" + JSON.stringify(pl, null, 2);
  utilResult("JWT decode", txt, `<pre class="yaml"><span class="c">header</span>\n${esc(JSON.stringify(h, null, 2))}\n\n<span class="c">payload</span>\n${esc(JSON.stringify(pl, null, 2))}</pre><div class="fdet" style="margin-top:8px">Decoded only — not verified. Use the JWT security tester to check the signature.</div>`);
}
function defang(v) { const d = v.replace(/https?:\/\//gi, m => m.replace(/t/gi, "x")).replace(/\./g, "[.]").replace(/@/g, "[@]"); utilResult("defang", d, `<pre class="cli">${esc(d)}</pre>`); }
function refang(v) { const d = v.replace(/\[\.\]/g, ".").replace(/\[@\]/g, "@").replace(/hxxps?/gi, m => m.toLowerCase().replace("xx", "tt")); utilResult("refang", d, `<pre class="cli">${esc(d)}</pre>`); }
function cidrInfo(v) {
  const m = v.trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/); if (!m) return toast("expected a.b.c.d/nn");
  const bits = +m[2]; if (bits > 32) return toast("prefix too big");
  const ipn = m[1].split(".").reduce((a, o) => (a << 8 >>> 0) + (+o), 0) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const net = (ipn & mask) >>> 0, bc = (net | (~mask >>> 0)) >>> 0, hosts = bits >= 31 ? (bits === 32 ? 1 : 2) : (bc - net - 1);
  const fmt = n => [n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255].join(".");
  const txt = `network   ${fmt(net)}\nbroadcast ${fmt(bc)}\nrange     ${fmt(net)} - ${fmt(bc)}\nmask      ${fmt(mask)}\nusable    ${hosts.toLocaleString()} hosts`;
  utilResult("CIDR " + m[0], txt, `<pre class="cli">${esc(txt)}</pre>`);
}
function uuidGen() { const u = crypto.randomUUID ? crypto.randomUUID() : "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, c => { const r = Math.random() * 16 | 0; return (c === "x" ? r : (r & 3 | 8)).toString(16); }); utilResult("UUID v4", u, `<pre class="cli">${esc(u)}</pre>`); }
function timestamp(v) {
  const s = v.trim(); let out;
  if (/^\d{10,13}$/.test(s)) { const ms = s.length === 13 ? +s : +s * 1000; out = "epoch " + s + "\nUTC   " + new Date(ms).toISOString(); }
  else { const d = new Date(s); if (isNaN(d)) return toast("paste an epoch or a date"); out = "input " + s + "\nepoch " + Math.floor(d.getTime() / 1000) + "\nUTC   " + d.toISOString(); }
  utilResult("timestamp", out, `<pre class="cli">${esc(out)}</pre>`);
}
async function sha256(v) { const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v)); const hex = [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join(""); utilResult("SHA-256", hex, `<pre class="cli">${esc(hex)}</pre>`); }
const UTILS = [
  { k: "JWT decode", f: jwtDecode }, { k: "base64 decode", f: b64decode }, { k: "base64 encode", f: b64encode },
  { k: "defang", f: defang }, { k: "refang", f: refang }, { k: "CIDR info", f: cidrInfo },
  { k: "SHA-256", f: v => sha256(v) }, { k: "timestamp", f: timestamp }, { k: "UUID", f: () => uuidGen() },
];

/* ============================ export ============================ */
function download(name, text, type) {
  const blob = new Blob([text], { type: type || "text/plain" }), url = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href = url; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(url), 2000);
}
function exportMd() {
  if (!workspace.length) return toast("workspace empty");
  let md = "# offsec-compass session\n\n_" + new Date().toISOString() + "_\n\n";
  [...workspace].reverse().forEach(r => { md += "## " + r.toolName + " (" + r.mode + ", " + r.ts + ")\n\n```\n" + r.copyText + "\n```\n\n"; });
  download("compass-session.md", md, "text/markdown");
}
function exportJson() { if (!workspace.length) return toast("workspace empty"); download("compass-session.json", JSON.stringify(workspace.map(r => ({ tool: r.toolName, mode: r.mode, ts: r.ts, output: r.copyText })), null, 2), "application/json"); }

/* ============================ boot UI ============================ */
function initConsole() {
  const ov = $("#override");
  ov.appendChild(el("option", "", "auto-detect")).value = "auto";
  ORDER.forEach(id => { const o = el("option", "", TOOLS[id].name + "  ·  " + id); o.value = id; ov.appendChild(o); });
  ov.value = "auto";
  $("#in").addEventListener("input", refresh);
  ov.addEventListener("change", refresh);
  $("#file").addEventListener("change", async e => { const f = e.target.files[0]; if (!f) return; $("#in").value = await f.text(); ov.value = "auto"; refresh(); });
  $("#run").addEventListener("click", () => { const id = currentTool(); if (id) runTool(id, $("#in").value); });
  // keyboard: Ctrl/Cmd+Enter runs
  $("#in").addEventListener("keydown", e => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); const id = currentTool(); if (id && $("#in").value.trim()) runTool(id, $("#in").value); } });
  // drag & drop a file onto the console
  const ta = $("#ta");
  ["dragenter", "dragover"].forEach(ev => ta.addEventListener(ev, e => { e.preventDefault(); ta.classList.add("drag"); }));
  ["dragleave", "dragend"].forEach(ev => ta.addEventListener(ev, e => { if (e.target === ta || !ta.contains(e.relatedTarget)) ta.classList.remove("drag"); }));
  ta.addEventListener("drop", async e => { e.preventDefault(); ta.classList.remove("drag"); const f = e.dataTransfer.files[0]; if (!f) return; $("#in").value = await f.text(); ov.value = "auto"; refresh(); });
  // utility chips
  const ub = $("#utilbar");
  UTILS.forEach(u => { const c = el("button", "chip", esc(u.k)); c.onclick = () => { const v = $("#in").value; if (!v.trim() && u.k !== "UUID") return toast("paste input first"); u.f(v); }; ub.appendChild(c); });
  // samples
  $("#samples").innerHTML = "samples: " + ORDER.filter(id => TOOLS[id].sample).map(id => `<a data-id="${id}">${esc(TOOLS[id].sample.label)}</a>`).join(" · ");
  $("#samples").querySelectorAll("a").forEach(a => a.onclick = () => { $("#in").value = TOOLS[a.dataset.id].sample.value; ov.value = "auto"; refresh(); $("#in").focus(); });
  $("#exportMd").onclick = exportMd; $("#exportJson").onclick = exportJson;
  $("#clearWs").onclick = () => { if (workspace.length) { workspace = []; saveWs(); renderWs(); toast("workspace cleared"); } };
  refresh();
}

/* ---- jobs ---- */
const JOBS = [
  { k: "aws", t: "AWS / cloud review", d: "Trust, vendor reach, secret blast-radius, AgentCore IAM", tools: ["_trustreach"] },
  { k: "privesc", t: "AWS IAM privesc", d: "Find escalation paths in an account snapshot", tools: ["iam"] },
  { k: "ir", t: "CloudTrail / incident", d: "Correlate activity back to one source", tools: ["_sourcepivot"] },
  { k: "mcp", t: "MCP servers & AI agents", d: "Audit SDKs, server code, exposed servers, OAuth", tools: ["_mcpsdk", "_semgrep", "_nuclei", "_issuer"] },
  { k: "net", t: "Network / service recon", d: "Triage an nmap scan into next moves", tools: ["nmap"] },
  { k: "api", t: "API security test", d: "Plan a test from an OpenAPI/Swagger spec", tools: ["api"] },
  { k: "jwt", t: "Tokens & auth", d: "Assess a JWT for forgeable signatures", tools: ["jwt"] },
  { k: "report", t: "Writing up findings", d: "Raw notes into a finding, CVSS, lint", tools: ["finding", "cvss", "lint"] },
  { k: "detect", t: "Detection engineering", d: "Turn a hunch into a Sigma rule", tools: ["sigma"] },
  { k: "phish", t: "Phishing triage", d: "Score a suspect email, pull defanged IOCs", tools: ["_phish"] },
  { k: "skill", t: "Agent-skill integrity", d: "Detect tampering or drift in installed skills", tools: ["_skillslock"] },
];
const selected = new Set();
function look(id) { if (id[0] === "_") { const x = EXTRA[id.slice(1)]; return x && Object.assign({}, x, { extra: true }); } const t = TOOLS[id]; return t && Object.assign({}, t, { local: t.run.mode === "local", claude: t.run.mode === "claude" }); }
function initJobs() {
  const grid = $("#jobs");
  JOBS.forEach(j => {
    const b = el("button", "card", `<span class="cbx">[ ]</span><h3>${esc(j.t)}</h3><p>${esc(j.d)}</p>`);
    b.onclick = () => { if (selected.has(j.k)) { selected.delete(j.k); b.classList.remove("sel"); b.querySelector(".cbx").textContent = "[ ]"; } else { selected.add(j.k); b.classList.add("sel"); b.querySelector(".cbx").textContent = "[x]"; } renderPicks(); };
    grid.appendChild(b);
  });
}
function renderPicks() {
  const host = $("#picks"); host.innerHTML = "";
  if (!selected.size) return;
  const ids = []; JOBS.filter(j => selected.has(j.k)).forEach(j => j.tools.forEach(id => { if (!ids.includes(id)) ids.push(id); }));
  host.appendChild(el("div", "eyebrow", '<span style="color:var(--accent)">→</span> Recommended'));
  ids.forEach(id => {
    const x = look(id); if (!x) return;
    const tag = x.local ? '<span class="tag local">runs here</span>' : x.claude ? '<span class="tag claude">with Claude</span>' : x.ui ? '<span class="tag local">browser UI</span>' : "";
    const tool = el("div", "tool", `<h4>${esc(x.name)}${tag}</h4><p class="why">${esc(x.blurb || x.desc || "")}</p>`);
    const acts = el("div", "acts", `<a class="tlink" href="${x.repo}" target="_blank" rel="noopener">repo ↗</a>`);
    if (x.ui) acts.appendChild(Object.assign(el("a", "tlink run", "▶ run in browser ↗"), { href: x.ui, target: "_blank", rel: "noopener" }));
    if (x.local) { const u = el("a", "tlink run", "▶ use in console ↑"); u.onclick = () => { $("#override").value = id; if (TOOLS[id].sample && !$("#in").value.trim()) $("#in").value = TOOLS[id].sample.value; refresh(); $(".console").scrollIntoView({ behavior: "smooth" }); $("#in").focus(); }; acts.appendChild(u); }
    if (x.claude) { const u = el("a", "tlink", "build a prompt ↑"); u.onclick = () => { $("#override").value = id; refresh(); $(".console").scrollIntoView({ behavior: "smooth" }); $("#in").focus(); }; acts.appendChild(u); }
    tool.appendChild(acts);
    if (x.cmd) tool.appendChild(el("pre", "cli", esc(x.cmd))).style.marginTop = "9px";
    host.appendChild(tool);
  });
}

/* ---- catalog ---- */
const CATALOG = [
  ["AWS & cloud", [["_trustreach"], ["_sourcepivot"], ["iam"]]],
  ["API, tokens & detection", [["api"], ["jwt"], ["sigma"]]],
  ["Reporting", [["finding"], ["cvss"], ["lint"]]],
  ["Email & recon", [["_phish"], ["nmap"]]],
  ["MCP & AI agents", [["_mcpsdk"], ["_semgrep"], ["_nuclei"], ["_issuer"], ["_skillslock"]]],
  ["Design", [["_palette"]]],
];
function initCatalog() {
  const host = $("#catalog");
  CATALOG.forEach(([title, items]) => {
    const d = el("details", "cat");
    let h = `<summary>${esc(title)} <span class="c">(${items.length})</span></summary><ul>`;
    items.forEach(([id]) => {
      const x = look(id); if (!x) return;
      const runs = x.local ? ' · <span class="ln" style="color:var(--live)">console</span>' : x.claude ? ' · <span class="ln" style="color:var(--accent)">Claude</span>' : x.ui ? ` · <a class="ln" href="${x.ui}" target="_blank" rel="noopener">browser UI</a>` : "";
      h += `<li><a class="ln" href="${x.repo}" target="_blank" rel="noopener"><b>${esc(x.name)}</b></a>${runs} — ${esc(x.blurb || x.desc || "")}</li>`;
    });
    d.innerHTML = h + "</ul>"; host.appendChild(d);
  });
}

/* ---- theme ---- */
function initTheme() {
  const saved = (() => { try { return localStorage.getItem("oc-theme"); } catch (e) { return null; } })();
  if (saved) document.documentElement.setAttribute("data-theme", saved);
  $("#theme").onclick = () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const isDark = cur ? cur === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    const next = isDark ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("oc-theme", next); } catch (e) {}
  };
}

/* ---- count ---- */
function initCount() { const repos = new Set([...Object.values(TOOLS), ...Object.values(EXTRA)].map(t => t.repo)); $("#ntools").textContent = repos.size; }

document.addEventListener("DOMContentLoaded", () => { loadWs(); initConsole(); initJobs(); initCatalog(); initTheme(); initCount(); renderWs(); });
