// MyanSec dashboard — vanilla JS, no libraries.
const $ = (id) => document.getElementById(id);

function showView(name) {
  document.querySelectorAll(".view").forEach((v) => v.classList.add("hidden"));
  $("view-" + name).classList.remove("hidden");
  document.querySelectorAll("nav button").forEach((b) =>
    b.classList.toggle("active", b.dataset.view === name));
  if (name === "dashboard") loadDashboard();
  if (name === "scans") loadScans();
  if (name === "findings") loadFindings();
  if (name === "settings") loadSettings();
}

document.querySelectorAll("nav button").forEach((b) =>
  b.addEventListener("click", () => showView(b.dataset.view)));
$("back-to-findings").addEventListener("click", () => showView("findings"));

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

async function loadDashboard() {
  const stats = await api("/api/stats");
  const sev = stats.by_severity || {};
  $("stats").innerHTML = ["critical", "high", "medium", "low"].map((s) =>
    `<div class="card ${s}"><div class="num">${sev[s] || 0}</div><div>${s}</div></div>`).join("")
    + `<div class="card"><div class="num">${stats.total_scans}</div><div>စကင် စုစုပေါင်း</div></div>`
    + `<div class="card"><div class="num">${stats.total_findings}</div><div>တွေ့ရှိချက် စုစုပေါင်း</div></div>`;
  const scans = await api("/api/scans?limit=5");
  $("latest-scans").innerHTML = scans.length
    ? "<ul>" + scans.map((s) => `<li>#${s.id} — ${esc(s.target)} (${esc(s.kind)}, ${s.total} ခု, ${esc(s.created_at)})</li>`).join("") + "</ul>"
    : "<p>စကင်မရှိသေးပါ။</p>";
}

async function loadScans() {
  const scans = await api("/api/scans?limit=50");
  $("scans-body").innerHTML = scans.map((s) =>
    `<tr><td>${s.id}</td><td>${esc(s.target)}</td><td>${esc(s.kind)}</td><td>${s.total}</td><td>${esc(s.created_at)}</td></tr>`).join("");
}

async function loadFindings() {
  const sev = $("filter-severity").value, status = $("filter-status").value;
  const q = new URLSearchParams();
  if (sev) q.set("severity", sev);
  if (status) q.set("status", status);
  const findings = await api("/api/findings?" + q.toString());
  $("findings-body").innerHTML = findings.map((f) =>
    `<tr data-id="${esc(f.id)}"><td>${esc(f.id)}</td><td class="sev-${esc(f.severity)}">${esc(f.severity)}</td><td>${esc(f.title_my)}</td><td>${esc(f.file)}:${f.line}</td><td>${esc(f.status)}</td></tr>`).join("");
  document.querySelectorAll("#findings-body tr").forEach((tr) =>
    tr.addEventListener("click", () => showDetail(tr.dataset.id)));
}

$("filter-severity").addEventListener("change", loadFindings);
$("filter-status").addEventListener("change", loadFindings);

async function showDetail(id) {
  const f = await api("/api/findings/" + encodeURIComponent(id));
  $("detail").innerHTML = `<div class="detail-box">
    <p><strong>[${esc(f.severity)}] ${esc(f.rule_id)} ${esc(f.cwe || "")}</strong> — ${esc(f.title_my)}</p>
    <p><strong>ဖိုင်:</strong> ${esc(f.file)}:${f.line}</p>
    <p><strong>အန္တရာယ်:</strong> ${esc(f.risk_my)}</p>
    <p><strong>ပြင်ဆင်နည်း:</strong> ${esc(f.remediation_my)}</p>
    <p><strong>PoC / ကုဒ်:</strong></p><pre><code>${esc(f.snippet)}</code></pre>
    <p><strong>Fix နမူနာ (English):</strong></p><pre><code>${esc(f.fix_en)}</code></pre>
    ${f.ai_explanation ? `<p><strong>AI ရှင်းလင်းချက် (${esc(f.ai_provider || "template")}):</strong></p><pre>${esc(f.ai_explanation)}</pre>` : ""}
    <p><strong>အခြေအနေ:</strong> ${esc(f.status)}
      <select id="detail-status">
        <option value="open"${f.status === "open" ? " selected" : ""}>open</option>
        <option value="fixed"${f.status === "fixed" ? " selected" : ""}>fixed</option>
        <option value="ignored"${f.status === "ignored" ? " selected" : ""}>ignored</option>
      </select>
      <button id="detail-save-status">သိမ်းပါ</button>
    </p>
    <p><button id="copy-agent">Copy for agent (ပြင်ဆင်ရန် prompt)</button></p>
  </div>`;
  $("detail-save-status").addEventListener("click", async () => {
    await api("/api/findings/" + encodeURIComponent(id) + "/status", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: $("detail-status").value }),
    });
    showDetail(id);
  });
  $("copy-agent").addEventListener("click", async () => {
    const text = `Fix this security finding:\nRule: ${f.rule_id} (${f.cwe}, ${f.severity})\n${f.title_my}\nFile: ${f.file}:${f.line}\nCode:\n${f.snippet}\nRisk: ${f.risk_my}\nRemediation: ${f.remediation_my}\nSuggested fix:\n${f.fix_en}`;
    await navigator.clipboard.writeText(text);
    $("copy-agent").textContent = "ကူးယူပြီးပါပြီ ✓";
  });
  showView("detail");
}

$("scan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("scan-result").textContent = "စကင်ဖတ်နေပါတယ်…";
  try {
    const r = await api("/api/scan", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: $("scan-path").value, generate: $("scan-generate").checked }),
    });
    $("scan-result").textContent = `ပြီးပါပြီ — ${r.files_scanned} ဖိုင်၊ တွေ့ရှိချက် ${r.total} ခု (high ${r.counts.high}, medium ${r.counts.medium}, low ${r.counts.low})။`;
    loadDashboard();
  } catch (err) {
    $("scan-result").textContent = "အမှား: " + err.message;
  }
});

$("webcheck-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("webcheck-result").textContent = "စစ်ဆေးနေပါတယ်…";
  try {
    const r = await api("/api/webcheck", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: $("webcheck-url").value }),
    });
    $("webcheck-result").textContent = `ပြီးပါပြီ — HTTP ${r.status_code}, တွေ့ရှိချက် ${r.total} ခု။`;
    $("webcheck-findings").innerHTML = r.findings.map((f) =>
      `<div class="detail-box"><p><strong>[${esc(f.severity)}] ${esc(f.title_my)}</strong></p><p>${esc(f.risk_my)}</p><p>${esc(f.remediation_my)}</p></div>`).join("");
  } catch (err) {
    $("webcheck-result").textContent = "အမှား: " + err.message;
  }
});

async function loadSettings() {
  const s = await api("/api/settings");
  $("settings-body").innerHTML = Object.entries(s.providers).map(([name, cfg]) =>
    `<div class="card"><strong>${esc(name)}</strong><br>model: ${esc(cfg.model)}<br>key: ${cfg.key_set ? "သတ်မှတ်ပြီးသား ✓ (key ကို မပြပါ)" : "မသတ်မှတ်ရသေးပါ"}</div>`).join("")
    + `<p>ပုံသေ provider: ${esc(s.default_provider || "none — template ရှင်းလင်းချက်သာ သုံးပါမယ်")}</p>`;
}

loadDashboard();
