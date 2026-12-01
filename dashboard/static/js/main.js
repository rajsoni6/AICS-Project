let currentDomain = "";
let pollInterval  = null;

const steps = ["DNS Recon", "WHOIS Lookup", "SSL Analysis", "Port Scan", "Tech Fingerprint", "AI Prediction", "Pentest Guidance", "Generating PDF"];

function startScan() {
  const domain = document.getElementById("domainInput").value.trim();
  if (!domain) { alert("Please enter a domain name."); return; }

  currentDomain = domain;
  document.getElementById("scanBtn").disabled = true;
  document.getElementById("btnText").textContent = "Scanning...";
  document.getElementById("resultsBox").style.display = "none";
  document.getElementById("pdfBtnBox").style.display  = "none";

  showProgress(0, "Starting AIRECON Engine...");

  fetch("/api/scan", {
    method : "POST",
    headers: { "Content-Type": "application/json" },
    body   : JSON.stringify({ domain })
  })
  .then(r => r.json())
  .then(() => pollStatus())
  .catch(e => { alert("Error: " + e); resetBtn(); });
}

function pollStatus() {
  let step = 0;
  pollInterval = setInterval(() => {
    fetch(`/api/status/${currentDomain}`)
      .then(r => r.json())
      .then(data => {
        if (step < steps.length) {
          showProgress(Math.round(((step + 1) / steps.length) * 95), `Running: ${steps[step]}`);
          markStep(step);
          step++;
        }
        if (data.status === "done") {
          clearInterval(pollInterval);
          showProgress(100, "Scan Complete! All phases done.");
          setTimeout(() => {
            document.getElementById("progressBox").style.display = "none";
            renderResults(data.result);
            if (data.predictions) renderPredictions(data.predictions);
            if (data.guidance)    renderPentest(data.guidance);
            if (data.pdf_name)    showPdfBtn(data.pdf_name);
            loadReports();
            resetBtn();
          }, 800);
        } else if (data.status === "error") {
          clearInterval(pollInterval);
          alert("Scan error: " + (data.error || "Unknown error"));
          resetBtn();
        }
      });
  }, 2500);
}

function showProgress(pct, text) {
  document.getElementById("progressBox").style.display = "block";
  document.getElementById("progressText").textContent  = text;
  document.getElementById("progressBar").style.width   = pct + "%";
  if (pct === 0) {
    document.getElementById("progressSteps").innerHTML =
      steps.map(s => `<span class="step-item">${s}</span>`).join("");
  }
}

function markStep(idx) {
  const items = document.querySelectorAll(".step-item");
  if (items[idx]) items[idx].classList.add("done");
}

function resetBtn() {
  document.getElementById("scanBtn").disabled = false;
  document.getElementById("btnText").textContent = "\u25B6 Start Scan";
}

function showPdfBtn(pdfName) {
  document.getElementById("pdfBtnBox").style.display = "block";
  document.getElementById("pdfDownloadBtn").onclick  = () => {
    window.location.href = `/api/download/${pdfName}`;
  };
}

// ── Render Recon Results ───────────────────────────────────
function renderResults(data) {
  document.getElementById("resultsBox").style.display = "block";
  showTab("dns");

  document.getElementById("res-ip").textContent = data.dns?.IP || "N/A";
  renderList("res-a",  data.dns?.A  || []);
  renderList("res-ns", data.dns?.NS || []);
  renderList("res-mx", data.dns?.MX || []);
  renderTags("res-subdomains", (data.dns?.subdomains || []).map(s => s.subdomain));

  const w = data.whois || {};
  const whoisKeys = ["domain_name","registrar","creation_date","expiration_date","org","country","state","city","dnssec"];
  document.getElementById("res-whois").innerHTML = whoisKeys.map(k =>
    `<div class="info-row">
      <span class="info-key">${k.replace(/_/g," ")}</span>
      <span class="info-val">${w[k] || "N/A"}</span>
    </div>`
  ).join("");

  const s = data.ssl || {};
  const sslEl = document.getElementById("res-ssl-status");
  sslEl.textContent = s.has_ssl ? "Secured" : "No SSL";
  sslEl.style.color = s.has_ssl ? "var(--green)" : "var(--red)";
  document.getElementById("res-ssl-issuer").textContent = s.issuer || "N/A";
  const daysEl = document.getElementById("res-ssl-days");
  daysEl.textContent = s.days_remaining !== undefined ? s.days_remaining + " days" : "N/A";
  daysEl.style.color = (s.days_remaining < 30) ? "var(--red)" : "var(--green)";
  document.getElementById("res-ssl-cipher").textContent = s.cipher_suite || "N/A";

  const tbody = document.getElementById("res-ports");
  const ports  = data.ports?.open_ports || [];
  tbody.innerHTML = ports.length
    ? ports.map(p => `<tr>
        <td><span class="port-badge">${p.port}</span></td>
        <td>${p.protocol}</td><td>${p.service}</td>
        <td>${p.product || "-"}</td><td>${p.version || "-"}</td>
      </tr>`).join("")
    : `<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:1.5rem">No open ports found or Nmap not installed</td></tr>`;

  const t = data.tech || {};
  document.getElementById("res-server").textContent  = t.server?.server     || "N/A";
  document.getElementById("res-powered").textContent = t.server?.powered_by || "N/A";
  renderTags("res-cms",             t.cms_detected || []);
  renderTags("res-headers-missing", t.security_headers?.missing || []);
  renderTags("res-headers-present", t.security_headers?.present || []);
}

// ── Render AI Predictions ──────────────────────────────────
function renderPredictions(pred) {
  if (!pred || !pred.predictions) return;

  const top = pred.predictions[0];

  document.getElementById("topAttackBanner").style.display = "flex";
  document.getElementById("topAttackTitle").textContent    = top.title;
  document.getElementById("topAttackDesc").textContent     = top.description;
  document.getElementById("topRiskScore").textContent      = top.risk_score;

  const circle = document.getElementById("topRiskCircle");
  circle.className = "risk-circle " + (top.severity === "Critical" ? "critical" : top.severity === "High" ? "high" : "");

  const badge = document.getElementById("topSeverityBadge");
  badge.textContent = top.severity;
  badge.className   = "severity-badge " + top.severity;

  document.getElementById("modelInfoBar").style.display = "flex";
  document.getElementById("modelAccText").textContent   = `Model Accuracy: ${(pred.model_accuracy * 100).toFixed(1)}%`;

  document.getElementById("predictionsList").innerHTML = pred.predictions.map((p, i) => {
    const isHigh   = p.risk_score >= 70;
    const barClass = isHigh ? "prob-bar-fill high-risk" : "prob-bar-fill";
    return `
    <div class="prediction-card ${i === 0 ? "top-card" : ""}">
      <div class="pred-header">
        <span class="pred-rank">#${i + 1}</span>
        <span class="pred-title">${p.title}</span>
        <span class="severity-badge ${p.severity}">${p.severity}</span>
        <span class="pred-label">${p.label}</span>
      </div>
      <div class="prob-bar-wrap">
        <span class="prob-label">Probability</span>
        <div class="prob-bar-bg"><div class="${barClass}" style="width:${p.probability}%"></div></div>
        <span class="prob-val">${p.probability}%</span>
      </div>
      <div class="prob-bar-wrap">
        <span class="prob-label">Risk Score</span>
        <div class="prob-bar-bg"><div class="${barClass}" style="width:${p.risk_score}%"></div></div>
        <span class="prob-val">${p.risk_score}</span>
      </div>
      <p class="pred-desc">${p.description}</p>
      <p class="pred-cwe">CWE: ${p.cwe}</p>
    </div>`;
  }).join("");
}

// ── Render Pentest Guidance ────────────────────────────────
function renderPentest(guidance) {
  if (!guidance || !guidance.guidance) return;

  const summary = guidance.summary || {};

  // Summary stats
  const summaryBox = document.getElementById("pentestSummaryBox");
  summaryBox.style.display = "flex";
  summaryBox.innerHTML = `
    <div class="pentest-stat total">
      <span class="ps-num">${guidance.total_attacks}</span>
      <span class="ps-label">Total Attacks</span>
    </div>
    <div class="pentest-stat critical">
      <span class="ps-num">${summary.critical_count || 0}</span>
      <span class="ps-label">Critical</span>
    </div>
    <div class="pentest-stat high">
      <span class="ps-num">${summary.high_count || 0}</span>
      <span class="ps-label">High</span>
    </div>
    <div class="pentest-stat medium">
      <span class="ps-num">${summary.medium_count || 0}</span>
      <span class="ps-label">Medium</span>
    </div>
    <div class="pentest-stat" style="flex:2; min-width:200px;">
      <span class="ps-num" style="font-size:1rem; color:var(--text)">${summary.top_priority || "N/A"}</span>
      <span class="ps-label">Top Priority Attack</span>
    </div>`;

  // Guidance cards
  document.getElementById("pentestList").innerHTML = guidance.guidance.map((g, i) => {
    const contextHtml = (g.context_notes || []).map(n =>
      `<div class="context-note">&#9888; ${n}</div>`
    ).join("");

    const stepsHtml = g.steps.map((s, idx) =>
      `<li><span class="step-num">${idx + 1}</span><span>${s}</span></li>`
    ).join("");

    const toolsHtml = g.tools.map(t =>
      `<span class="tool-tag">${t}</span>`
    ).join("");

    const payloadsHtml = g.payloads.map(p =>
      `<div class="payload-line">${escHtml(p)}</div>`
    ).join("");

    const remHtml = g.remediation.map(r =>
      `<li>${r}</li>`
    ).join("");

    return `
    <div class="pentest-card">
      <div class="pentest-card-header" onclick="togglePentest(${i})">
        <div style="display:flex;align-items:center;gap:0.8rem;flex:1;flex-wrap:wrap;">
          <span class="pred-rank">#${i + 1}</span>
          <span class="pentest-card-title">${g.title}</span>
          <span class="pred-label" style="font-size:0.72rem">${g.label}</span>
        </div>
        <div class="pentest-card-meta">
          <span class="severity-badge ${g.severity}">${g.severity}</span>
          <span style="font-size:0.8rem;color:var(--text-muted)">Score: <b>${g.risk_score}</b></span>
          <span class="pentest-toggle" id="toggle-${i}">&#9660;</span>
        </div>
      </div>
      <div class="pentest-card-body" id="pentest-body-${i}">

        <div class="pt-section">
          <div class="pt-section-title">&#128269; Overview</div>
          <p style="font-size:0.88rem;color:var(--text-muted)">${g.overview}</p>
        </div>

        ${contextHtml ? `<div class="pt-section">
          <div class="pt-section-title">&#127919; Context (Based on Your Recon)</div>
          ${contextHtml}
        </div>` : ""}

        <div class="pt-section">
          <div class="pt-section-title">&#128295; Tools Required</div>
          <div>${toolsHtml}</div>
        </div>

        <div class="pt-section">
          <div class="pt-section-title">&#9654; Step-by-Step Testing</div>
          <ul class="pt-steps">${stepsHtml}</ul>
        </div>

        <div class="pt-section">
          <div class="pt-section-title">&#128187; Payloads & Commands</div>
          <div class="payload-box">${payloadsHtml}</div>
        </div>

        <div class="pt-section">
          <div class="pt-section-title">&#128737; Remediation</div>
          <ul class="remediation-list">${remHtml}</ul>
        </div>

      </div>
    </div>`;
  }).join("");
}

function togglePentest(idx) {
  const body   = document.getElementById(`pentest-body-${idx}`);
  const toggle = document.getElementById(`toggle-${idx}`);
  const isOpen = body.classList.contains("open");
  body.classList.toggle("open", !isOpen);
  toggle.classList.toggle("open", !isOpen);
}

function escHtml(str) {
  return str.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

function renderList(id, items) {
  document.getElementById(id).innerHTML = items.length
    ? items.map(i => `<p style="font-size:0.88rem;padding:0.15rem 0">${i}</p>`).join("")
    : `<p style="color:var(--text-muted);font-size:0.85rem">None</p>`;
}

function renderTags(id, items) {
  document.getElementById(id).innerHTML = items.length
    ? items.map(i => `<span class="tag">${i}</span>`).join("")
    : `<span style="color:var(--text-muted);font-size:0.85rem">None detected</span>`;
}

function showTab(name) {
  document.querySelectorAll(".tab-content").forEach(el => el.classList.remove("active"));
  document.querySelectorAll(".tab").forEach(el => el.classList.remove("active"));
  document.getElementById("tab-" + name).classList.add("active");
  document.querySelectorAll(".tab").forEach(el => {
    if (el.getAttribute("data-tab") === name) el.classList.add("active");
  });
}

function loadReports() {
  fetch("/api/reports")
    .then(r => r.json())
    .then(data => {
      const list  = document.getElementById("reportsList");
      const pdfs  = data.pdf  || [];
      const jsons = data.json || [];
      if (!pdfs.length && !jsons.length) {
        list.innerHTML = `<p style="color:var(--text-muted)">No reports found yet.</p>`;
        return;
      }
      let html = "";
      pdfs.forEach(f => {
        html += `<div class="report-item">
          <span>&#128196; ${f}</span>
          <button class="btn-view" onclick="window.location.href='/api/download/${f}'">&#11015; PDF</button>
        </div>`;
      });
      jsons.forEach(f => {
        html += `<div class="report-item">
          <span>&#128203; ${f}</span>
          <button class="btn-view" onclick="viewReport('${f}')">View</button>
        </div>`;
      });
      list.innerHTML = html;
    });
}

function viewReport(filename) {
  fetch(`/api/report/${filename}`)
    .then(r => r.json())
    .then(data => {
      document.getElementById("domainInput").value = data.meta?.domain || "";
      renderResults(data);
      document.getElementById("resultsBox").style.display = "block";
      document.getElementById("scan").scrollIntoView({ behavior: "smooth" });
    });
}

window.onload = () => loadReports();
