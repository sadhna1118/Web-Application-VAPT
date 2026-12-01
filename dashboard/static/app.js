/* VAPT Tactical Command Deck — Strictly CSP-compliant, zero-innerHTML frontend */

(() => {
  "use strict";

  const state = {
    overview: null,
    selectedFindingId: null,
    severityFilter: "ALL",
    searchQuery: "",
    remediatedIds: new Set(),
    hoveredNodeId: null,
    selectedNodeId: null,
    repeaterCase: "BURP-01",
    repeaterFixedMode: false,
    activeFilePath: "README.md",
    cvssMetrics: { AV: "N", AC: "L", PR: "L", UI: "N", S: "U", C: "H", I: "L", A: "N" },
    theme: "cyber-noir",
    scanlines: true,
    staticMode: false,
    animFrame: 0,
  };

  const CVSS_SPEC = [
    { key: "AV", label: "Attack Vector (AV)", opts: [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]] },
    { key: "AC", label: "Attack Complexity (AC)", opts: [["L", "Low"], ["H", "High"]] },
    { key: "PR", label: "Privileges Required (PR)", opts: [["N", "None"], ["L", "Low"], ["H", "High"]] },
    { key: "UI", label: "User Interaction (UI)", opts: [["N", "None"], ["R", "Required"]] },
    { key: "S", label: "Scope (S)", opts: [["U", "Unchanged"], ["C", "Changed"]] },
    { key: "C", label: "Confidentiality (C)", opts: [["N", "None"], ["L", "Low"], ["H", "High"]] },
    { key: "I", label: "Integrity (I)", opts: [["N", "None"], ["L", "Low"], ["H", "High"]] },
    { key: "A", label: "Availability (A)", opts: [["N", "None"], ["L", "Low"], ["H", "High"]] },
  ];

  const BURP_REPLAY_CASES = {
    "BURP-01": {
      label: "BURP-01 // Admin Config BAC",
      findingId: "VAPT-03",
      request: [
        "GET /rest/admin/application-configuration HTTP/1.1",
        "Host: [::1]:42000",
        "Accept: application/json, text/plain, */*",
        "Referer: http://[::1]:42000/",
        "Connection: keep-alive",
        "",
        "(No Authorization header or admin session cookie sent)",
      ].join("\n"),
      vulnResponse: [
        "HTTP/1.1 200 OK",
        "Access-Control-Allow-Origin: *",
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: SAMEORIGIN",
        "Feature-Policy: payment 'self'",
        "X-Recruiting: /#/jobs",
        "Content-Type: application/json; charset=utf-8",
        "Content-Length: 21737",
        "",
        "{",
        '  "config": {',
        '    "server": { "port": 42000, "baseUrl": "http://localhost:3000" },',
        '    "application": { "domain": "juice-sh.op", "name": "OWASP Juice Shop" },',
        '    "challenges": { "...internal flags & metadata exposed..." }',
        "  }",
        "}",
      ].join("\n"),
      fixedResponse: [
        "HTTP/1.1 403 Forbidden",
        "Access-Control-Allow-Origin: https://app.example.com",
        "Content-Security-Policy: default-src 'self'; script-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'self'",
        "Permissions-Policy: payment=(self)",
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: SAMEORIGIN",
        "Content-Type: application/json; charset=utf-8",
        "",
        '{ "error": "Forbidden: administrator role required" }',
      ].join("\n"),
      vulnVerdict: "CONFIRMED BROKEN ACCESS CONTROL (VAPT-03, CVSS 5.3): Unauthenticated client retrieved 21,737 bytes of internal admin config.",
      fixedVerdict: "MITIGATED (Phase 6 RBAC Middleware): Route enforces authenticated JWT + req.user.role === 'admin', returning 403 Forbidden.",
    },
    "BURP-02": {
      label: "BURP-02 // Horizontal IDOR",
      findingId: "VAPT-01",
      request: [
        "GET /rest/basket/1 HTTP/1.1",
        "Host: [::1]:42000",
        "Authorization: Bearer [REDACTED_USER23_JWT]",
        "X-User-Email: [REDACTED_LAB_EMAIL]",
        "Accept: application/json, text/plain, */*",
        "",
        "(Authenticated as UserId: 23 [basket id: 6], tampered path -> /rest/basket/1)",
      ].join("\n"),
      vulnResponse: [
        "HTTP/1.1 200 OK",
        "Access-Control-Allow-Origin: *",
        "Content-Type: application/json; charset=utf-8",
        "Content-Length: 1310",
        "",
        "{",
        '  "status": "success",',
        '  "data": {',
        '    "id": 1,',
        '    "UserId": 1,',
        '    "Products": [ { "id": 1, "name": "Apple Juice (1000ml)" } ]',
        "  }",
        "}",
      ].join("\n"),
      fixedResponse: [
        "HTTP/1.1 403 Forbidden",
        "Access-Control-Allow-Origin: https://app.example.com",
        "Content-Security-Policy: default-src 'self'; script-src 'self'; frame-ancestors 'self'",
        "Content-Type: application/json; charset=utf-8",
        "",
        '{ "error": "Access denied: basket ownership mismatch" }',
      ].join("\n"),
      vulnVerdict: "CONFIRMED HORIZONTAL IDOR (VAPT-01, CVSS 7.1 High): UserId 23 read UserId 1's private basket contents (1,310 bytes).",
      fixedVerdict: "MITIGATED (Phase 6 Ownership Check): Basket.findOne({ where: { id: basketId, UserId: req.user.id } }) blocks cross-user reads.",
    },
    "BURP-03": {
      label: "BURP-03 // SQLi Boundary",
      findingId: "VAPT-07",
      request: [
        "GET /rest/products/search?q=' HTTP/1.1",
        "Host: [::1]:42000",
        "Accept: application/json, text/plain, */*",
        "Referer: http://[::1]:42000/",
        "Connection: keep-alive",
      ].join("\n"),
      vulnResponse: [
        "HTTP/1.1 200 OK",
        "Access-Control-Allow-Origin: *",
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: SAMEORIGIN",
        "Feature-Policy: payment 'self'",
        "X-Recruiting: /#/jobs",
        "Content-Type: application/json; charset=utf-8",
        "Content-Length: 30",
        "",
        '{ "status": "success", "data": [] }',
      ].join("\n"),
      fixedResponse: [
        "HTTP/1.1 200 OK",
        "Access-Control-Allow-Origin: https://app.example.com",
        "Content-Security-Policy: default-src 'self'; script-src 'self'; frame-ancestors 'self'",
        "Permissions-Policy: payment=(self)",
        "X-Content-Type-Options: nosniff",
        "Content-Type: application/json; charset=utf-8",
        "",
        '{ "status": "success", "data": [] }',
      ].join("\n"),
      vulnVerdict: "TESTED INFORMATIONAL (VAPT-07, CVSS 0.0): Single-quote boundary returned clean empty array with no SQL error leakage; headers still weak.",
      fixedVerdict: "HARDENED (Parameterized Query + Strict Headers): Injection safe AND wildcard CORS/legacy headers removed.",
    },
    "BURP-04": {
      label: "BURP-04 // CORS & CSP Audit",
      findingId: "VAPT-04",
      request: [
        "OPTIONS /rest/products/search HTTP/1.1",
        "Host: localhost:42000",
        "Origin: https://untrusted-attacker.example",
        "Access-Control-Request-Method: GET",
      ].join("\n"),
      vulnResponse: [
        "HTTP/1.1 204 No Content",
        "Access-Control-Allow-Origin: *",
        "Access-Control-Allow-Methods: GET,HEAD,PUT,PATCH,POST,DELETE",
        "Vary: Access-Control-Request-Headers",
        "(Content-Security-Policy: MISSING)",
        "(Feature-Policy: payment 'self' -- deprecated)",
      ].join("\n"),
      fixedResponse: [
        "HTTP/1.1 204 No Content",
        "Access-Control-Allow-Origin: https://app.example.com",
        "Vary: Origin",
        "Content-Security-Policy: default-src 'self'; script-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'self'",
        "Permissions-Policy: payment=(self)",
      ].join("\n"),
      vulnVerdict: "CONFIRMED MISCONFIGURATION (VAPT-04 & VAPT-05, CVSS 5.3): Wildcard CORS (*) + Missing CSP confirmed across ZAP, Nmap & Burp.",
      fixedVerdict: "MITIGATED (Helmet CSP + Explicit Origin Allowlist): Untrusted origins blocked; strict CSP & Permissions-Policy enforced.",
    },
  };

  const PHASE_METADATA = [
    { num: "PHASE 01", name: "Scope & ROE", file: "01-Scope/scope.md" },
    { num: "PHASE 02", name: "Recon & Nmap", file: "02-Reconnaissance/endpoints.md" },
    { num: "PHASE 03", name: "OWASP ZAP Scan", file: "03-ZAP-Scanning/README.md" },
    { num: "PHASE 04", name: "Manual Validation", file: "04-Manual-Testing/vulnerability-validation.md" },
    { num: "PHASE 05", name: "Burp Repeater", file: "05-Burp-Suite/testing-notes.md" },
    { num: "PHASE 06", name: "Remediation", file: "06-Remediation/security-fixes.md" },
    { num: "PHASE 07", name: "Re-Scanning", file: "07-Rescanning/README.md" },
    { num: "PHASE 08", name: "PDF & QA Tests", file: "08-Final-Report/generate_pdf.py" },
  ];

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function severityBucket(sevText) {
    const lower = String(sevText || "").toLowerCase();
    if (lower.includes("high") || lower.includes("critical")) return "High";
    if (lower.includes("medium")) return "Medium";
    if (lower.includes("low")) return "Low";
    return "Informational";
  }

  function badgeClassForSeverity(sevText) {
    const bucket = severityBucket(sevText);
    if (bucket === "High") return "badge badge-high";
    if (bucket === "Medium") return "badge badge-med";
    if (bucket === "Low") return "badge badge-low";
    return "badge badge-info";
  }

  function computeCvss31(metrics) {
    const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
    const AC = { L: 0.77, H: 0.44 };
    const PR_U = { N: 0.85, L: 0.62, H: 0.27 };
    const PR_C = { N: 0.85, L: 0.68, H: 0.5 };
    const UI = { N: 0.85, R: 0.62 };
    const CIA = { N: 0.0, L: 0.22, H: 0.56 };

    const s = metrics.S || "U";
    const pr = (s === "C" ? PR_C : PR_U)[metrics.PR || "N"];
    const iss = 1 - (1 - CIA[metrics.C]) * (1 - CIA[metrics.I]) * (1 - CIA[metrics.A]);
    const impact = s === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
    const exploitability = 8.22 * AV[metrics.AV] * AC[metrics.AC] * pr * UI[metrics.UI];

    if (impact <= 0) return { score: 0.0, label: "NONE", sla: "Best-practice recommendation" };
    const raw = s === "U" ? Math.min(impact + exploitability, 10) : Math.min(1.08 * (impact + exploitability), 10);
    const rounded = Math.ceil(Math.round(raw * 100000) / 10000) / 10;

    if (rounded >= 9.0) return { score: rounded, label: "CRITICAL", sla: "Immediate SLA: 24-48 hours" };
    if (rounded >= 7.0) return { score: rounded, label: "HIGH", sla: "Urgent SLA: 7 days" };
    if (rounded >= 4.0) return { score: rounded, label: "MEDIUM", sla: "Scheduled SLA: 30 days" };
    if (rounded > 0.0) return { score: rounded, label: "LOW", sla: "Hardening backlog" };
    return { score: 0.0, label: "NONE", sla: "Best-practice recommendation" };
  }

  function parseCvssVector(vec) {
    if (!vec || !vec.startsWith("CVSS:3.1/")) return null;
    const out = { ...state.cvssMetrics };
    for (const part of vec.split("/").slice(1)) {
      const [k, v] = part.split(":");
      if (k in out && v) out[k] = v;
    }
    return out;
  }

  function switchTab(tabId) {
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.tab === tabId);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("is-active", panel.id === `tab-${tabId}`);
    });
  }

  function computePosture() {
    const findings = state.overview ? state.overview.findings : [];
    let totalWeight = 0;
    let remainingWeight = 0;
    for (const f of findings) {
      const score = Number.parseFloat(f.cvss_score) || 0;
      if (score <= 0) continue;
      totalWeight += score;
      if (!state.remediatedIds.has(f.id)) remainingWeight += score;
    }
    if (totalWeight === 0) return 100;
    return Math.round(((totalWeight - remainingWeight) / totalWeight) * 100);
  }

  function renderKpis() {
    const container = $("kpi-strip");
    clearEl(container);
    const findings = state.overview.findings || [];
    const activeHigh = findings.filter((f) => severityBucket(f.severity) === "High" && !state.remediatedIds.has(f.id)).length;
    const activeMed = findings.filter((f) => severityBucket(f.severity) === "Medium" && !state.remediatedIds.has(f.id)).length;
    const posture = computePosture();
    const pdfBytes = state.overview.artifacts?.pdf?.size_bytes || 0;

    const cards = [
      { label: "Total Findings Tracked", val: String(findings.length), sub: "VAPT-01 to VAPT-07", cls: "" },
      { label: "Active High Risks", val: String(activeHigh), sub: "IDOR + Angular 20.3.21", cls: activeHigh > 0 ? "is-high" : "is-safe" },
      { label: "Active Medium Risks", val: String(activeMed), sub: "BAC, CSP, Wildcard CORS", cls: activeMed > 0 ? "is-med" : "is-safe" },
      { label: "Simulated Posture", val: `${posture}%`, sub: `${state.remediatedIds.size} remediations toggled`, cls: posture >= 80 ? "is-safe" : "" },
      { label: "PDF Artifact Size", val: `${(pdfBytes / 1024).toFixed(1)} KB`, sub: "VAPT-Final-Report.pdf", cls: "is-safe" },
    ];

    for (const c of cards) {
      const box = el("div", `kpi-box ${c.cls}`);
      box.appendChild(el("span", "kpi-label", c.label));
      box.appendChild(el("strong", "kpi-val", c.val));
      box.appendChild(el("span", "kpi-sub", c.sub));
      container.appendChild(box);
    }

    $("posture-score-text").textContent = `${posture}%`;
  }

  function renderRemediationToggles() {
    const host = $("remediation-toggles");
    clearEl(host);
    const findings = (state.overview.findings || []).filter((f) => Number.parseFloat(f.cvss_score) > 0);
    for (const f of findings) {
      const checked = state.remediatedIds.has(f.id);
      const row = el("label", `sim-toggle ${checked ? "is-fixed" : ""}`);
      const txt = el("span", "", `${f.id}: ${f.title.slice(0, 44)}${f.title.length > 44 ? "..." : ""}`);
      const input = document.createElement("input");
      input.type = "checkbox";
      input.checked = checked;
      input.addEventListener("change", () => {
        if (input.checked) state.remediatedIds.add(f.id);
        else state.remediatedIds.delete(f.id);
        renderKpis();
        renderRemediationToggles();
        renderComparisonTable();
      });
      row.appendChild(txt);
      row.appendChild(input);
      host.appendChild(row);
    }
  }

  function renderComparisonTable() {
    const tbody = $("comparison-tbody");
    clearEl(tbody);
    const rows = state.overview.before_after_comparison || [];
    const mapping = ["VAPT-01", "VAPT-02", "VAPT-03", "VAPT-04", "VAPT-07"];

    rows.forEach((row, idx) => {
      const linkedId = mapping[idx];
      const simulatedFix = linkedId && state.remediatedIds.has(linkedId);
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "", row.control));
      tr.appendChild(el("td", "", row.before));
      tr.appendChild(el("td", "", simulatedFix ? "Phase 6 fix simulated -> Verified Closed in Re-Scan" : row.after));
      const statusCell = document.createElement("td");
      const isSafe = simulatedFix || String(row.status).toLowerCase().includes("safe");
      statusCell.appendChild(el("span", isSafe ? "badge badge-safe" : "badge badge-high", simulatedFix ? "Simulated Fixed" : row.status));
      tr.appendChild(statusCell);
      tbody.appendChild(tr);
    });
  }

  function buildTopologyNodes(width, height) {
    const cx = width * 0.5;
    const cy = height * 0.5;
    const findings = state.overview?.findings || [];
    const nodes = [
      {
        id: "TARGET",
        label: "Juice Shop :42000",
        sub: "Localhost Target",
        x: cx,
        y: cy,
        r: 28,
        sev: "TARGET",
        cvss: "-",
        owasp: "OWASP WSTG Target",
      },
    ];

    const radiusX = width * 0.36;
    const radiusY = height * 0.36;
    findings.forEach((f, idx) => {
      const angle = (idx / Math.max(findings.length, 1)) * Math.PI * 2 - Math.PI / 2;
      nodes.push({
        id: f.id,
        label: f.id,
        sub: f.affected_component.replace("http://localhost:42000", ""),
        x: cx + Math.cos(angle) * radiusX,
        y: cy + Math.sin(angle) * radiusY,
        r: 19,
        sev: severityBucket(f.severity),
        cvss: f.cvss_score,
        owasp: f.owasp_category,
        finding: f,
      });
    });
    return nodes;
  }

  function colorForNode(node) {
    if (node.id === "TARGET") return "#38bdf8";
    if (state.remediatedIds.has(node.id)) return "#10b981";
    if (node.sev === "High") return "#ff2e63";
    if (node.sev === "Medium") return "#ffb800";
    if (node.sev === "Low") return "#38bdf8";
    return "#10b981";
  }

  function drawTopologyAndRadar(tick) {
    const topoCanvas = $("topology-canvas");
    if (topoCanvas && state.overview) {
      const ctx = topoCanvas.getContext("2d");
      const w = topoCanvas.width;
      const h = topoCanvas.height;
      ctx.clearRect(0, 0, w, h);

      // Subtle tactical rings
      ctx.strokeStyle = "rgba(56, 189, 248, 0.10)";
      ctx.lineWidth = 1;
      for (const rad of [75, 135, 195]) {
        ctx.beginPath();
        ctx.arc(w / 2, h / 2, rad, 0, Math.PI * 2);
        ctx.stroke();
      }

      const nodes = buildTopologyNodes(w, h);
      const center = nodes[0];

      // Draw edges and pulsing packet dots
      for (let i = 1; i < nodes.length; i++) {
        const n = nodes[i];
        const col = colorForNode(n);
        ctx.strokeStyle = col;
        ctx.globalAlpha = 0.4;
        ctx.lineWidth = state.hoveredNodeId === n.id || state.selectedNodeId === n.id ? 2.6 : 1.4;
        ctx.beginPath();
        ctx.moveTo(center.x, center.y);
        ctx.lineTo(n.x, n.y);
        ctx.stroke();

        const p = ((tick * 0.012 + i * 0.17) % 1);
        const px = center.x + (n.x - center.x) * p;
        const py = center.y + (n.y - center.y) * p;
        ctx.globalAlpha = 0.95;
        ctx.fillStyle = col;
        ctx.beginPath();
        ctx.arc(px, py, 3, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;

      // Draw nodes
      for (const n of nodes) {
        const col = colorForNode(n);
        const active = state.hoveredNodeId === n.id || state.selectedNodeId === n.id;

        if (active) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.r + 7, 0, Math.PI * 2);
          ctx.strokeStyle = col;
          ctx.lineWidth = 2;
          ctx.stroke();
        }

        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = "#07101f";
        ctx.fill();
        ctx.lineWidth = 2.2;
        ctx.strokeStyle = col;
        ctx.stroke();

        ctx.fillStyle = "#f1f5f9";
        ctx.font = "bold 11px ui-monospace, monospace";
        ctx.textAlign = "center";
        ctx.fillText(n.label, n.x, n.y + 4);

        ctx.fillStyle = "#94a3b8";
        ctx.font = "10px ui-monospace, monospace";
        const shortSub = n.sub.length > 26 ? `${n.sub.slice(0, 24)}..` : n.sub;
        ctx.fillText(shortSub, n.x, n.y + n.r + 14);
      }
    }

    const radarCanvas = $("radar-canvas");
    if (radarCanvas && state.overview) {
      const ctx = radarCanvas.getContext("2d");
      const w = radarCanvas.width;
      const h = radarCanvas.height;
      const cx = w / 2;
      const cy = h / 2 + 4;
      const maxR = Math.min(w, h) * 0.34;
      ctx.clearRect(0, 0, w, h);

      const axes = [
        { label: "A01 Access", ids: ["VAPT-01", "VAPT-03"] },
        { label: "A06 Vuln JS", ids: ["VAPT-02"] },
        { label: "A05 CSP/CORS", ids: ["VAPT-04", "VAPT-05"] },
        { label: "A08 Integrity", ids: ["VAPT-06"] },
        { label: "A03 Injection", ids: ["VAPT-07"] },
      ];

      // Grid rings
      for (const ring of [0.33, 0.66, 1.0]) {
        ctx.beginPath();
        axes.forEach((_, idx) => {
          const ang = (idx / axes.length) * Math.PI * 2 - Math.PI / 2;
          const x = cx + Math.cos(ang) * maxR * ring;
          const y = cy + Math.sin(ang) * maxR * ring;
          if (idx === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        });
        ctx.closePath();
        ctx.strokeStyle = "rgba(124, 150, 182, 0.25)";
        ctx.stroke();
      }

      // Compute risk scores per axis
      const findingsById = new Map((state.overview.findings || []).map((f) => [f.id, f]));
      const values = axes.map((ax) => {
        let maxScore = 1.0;
        for (const id of ax.ids) {
          const f = findingsById.get(id);
          if (!f) continue;
          const s = state.remediatedIds.has(id) ? 0.5 : Math.max(1.2, Number.parseFloat(f.cvss_score) || 0.8);
          if (s > maxScore) maxScore = s;
        }
        return Math.min(maxScore / 10.0, 1.0);
      });

      // Axis lines and labels
      axes.forEach((ax, idx) => {
        const ang = (idx / axes.length) * Math.PI * 2 - Math.PI / 2;
        const x = cx + Math.cos(ang) * maxR;
        const y = cy + Math.sin(ang) * maxR;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(x, y);
        ctx.strokeStyle = "rgba(124, 150, 182, 0.28)";
        ctx.stroke();

        const lx = cx + Math.cos(ang) * (maxR + 22);
        const ly = cy + Math.sin(ang) * (maxR + 18);
        ctx.fillStyle = "#cbd5e1";
        ctx.font = "bold 10px ui-monospace, monospace";
        ctx.textAlign = "center";
        ctx.fillText(ax.label, lx, ly);
      });

      // Risk polygon
      ctx.beginPath();
      values.forEach((v, idx) => {
        const ang = (idx / axes.length) * Math.PI * 2 - Math.PI / 2;
        const x = cx + Math.cos(ang) * maxR * v;
        const y = cy + Math.sin(ang) * maxR * v;
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.closePath();
      const posture = computePosture();
      ctx.fillStyle = posture >= 80 ? "rgba(16, 185, 129, 0.25)" : "rgba(255, 46, 99, 0.26)";
      ctx.strokeStyle = posture >= 80 ? "#10b981" : "#ff2e63";
      ctx.lineWidth = 2;
      ctx.fill();
      ctx.stroke();

      // Sweep line
      const sweepAng = (tick * 0.025) % (Math.PI * 2);
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(sweepAng) * maxR, cy + Math.sin(sweepAng) * maxR);
      ctx.strokeStyle = "rgba(0, 245, 212, 0.35)";
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }
  }

  function setupTopologyInteraction() {
    const canvas = $("topology-canvas");
    if (!canvas) return;

    function hitTest(evt) {
      if (!state.overview) return null;
      const rect = canvas.getBoundingClientRect();
      const sx = (evt.clientX - rect.left) * (canvas.width / rect.width);
      const sy = (evt.clientY - rect.top) * (canvas.height / rect.height);
      const nodes = buildTopologyNodes(canvas.width, canvas.height);
      for (const n of nodes) {
        const dist = Math.hypot(sx - n.x, sy - n.y);
        if (dist <= n.r + 8) return n;
      }
      return null;
    }

    canvas.addEventListener("mousemove", (evt) => {
      const hit = hitTest(evt);
      state.hoveredNodeId = hit ? hit.id : null;
      if (hit && hit.finding) {
        $("topology-inspector").textContent =
          `${hit.finding.id} (${hit.finding.severity} | CVSS ${hit.finding.cvss_score}) — ${hit.finding.title} | Component: ${hit.finding.affected_component}`;
      }
    });

    canvas.addEventListener("click", (evt) => {
      const hit = hitTest(evt);
      if (!hit) return;
      state.selectedNodeId = hit.id;
      $("topology-selected-badge").textContent = `NODE: ${hit.id}`;
      if (hit.finding) {
        selectFinding(hit.finding.id);
        switchTab("findings");
      }
    });
  }

  function renderFindingsList() {
    const list = $("finding-list");
    clearEl(list);
    const q = state.searchQuery.trim().toLowerCase();
    const findings = (state.overview.findings || []).filter((f) => {
      const sevOk = state.severityFilter === "ALL" || severityBucket(f.severity) === state.severityFilter;
      const text = `${f.id} ${f.title} ${f.owasp_category} ${f.affected_component} ${f.description}`.toLowerCase();
      return sevOk && (!q || text.includes(q));
    });

    if (!findings.length) {
      list.appendChild(el("div", "dossier-row", "No matching findings for current filter."));
      return;
    }

    for (const f of findings) {
      const btn = el("button", `finding-item ${state.selectedFindingId === f.id ? "is-selected" : ""}`);
      btn.type = "button";
      const top = el("div", "finding-item-top");
      top.appendChild(el("strong", "", `${f.id} · CVSS ${f.cvss_score}`));
      top.appendChild(el("span", badgeClassForSeverity(f.severity), severityBucket(f.severity)));
      btn.appendChild(top);
      btn.appendChild(el("div", "finding-item-title", f.title));
      btn.addEventListener("click", () => selectFinding(f.id));
      list.appendChild(btn);
    }
  }

  function selectFinding(findingId) {
    state.selectedFindingId = findingId;
    renderFindingsList();
    const finding = (state.overview.findings || []).find((f) => f.id === findingId);
    const body = $("finding-detail-body");
    clearEl(body);
    if (!finding) return;

    const head = el("div", "card-head");
    const titleWrap = document.createElement("div");
    titleWrap.appendChild(el("h2", "card-title", `${finding.id}: ${finding.title}`));
    titleWrap.appendChild(el("p", "card-sub", `${finding.owasp_category} | ${finding.affected_component}`));
    head.appendChild(titleWrap);
    head.appendChild(el("span", badgeClassForSeverity(finding.severity), `CVSS ${finding.cvss_score}`));
    body.appendChild(head);

    const grid = el("div", "dossier-grid");
    const fields = [
      ["Severity & CVSS Vector", `${finding.severity} | ${finding.cvss_vector}`],
      ["Technical Description", finding.description],
      ["Business & Security Impact", finding.impact],
      ["Observed Evidence", finding.evidence],
      ["Recommended Remediation", finding.recommendation],
    ];
    for (const [k, v] of fields) {
      const row = el("div", "dossier-row");
      row.appendChild(el("div", "dossier-label", k));
      row.appendChild(el("div", "dossier-val", v));
      grid.appendChild(row);
    }
    body.appendChild(grid);

    const parsed = parseCvssVector(finding.cvss_vector);
    if (parsed) {
      state.cvssMetrics = parsed;
      renderCvssCalculator();
    }
  }

  function renderCvssCalculator() {
    const grid = $("cvss-metric-grid");
    clearEl(grid);
    const res = computeCvss31(state.cvssMetrics);
    $("cvss-sim-score").textContent = res.score.toFixed(1);
    const sevBadge = $("cvss-sim-sev");
    sevBadge.textContent = res.label;
    sevBadge.className = badgeClassForSeverity(res.label);
    $("cvss-sla-display").textContent = `${res.sla} — Click pills below to model remediation impact.`;
    $("cvss-vector-display").textContent =
      "CVSS:3.1/" + CVSS_SPEC.map((m) => `${m.key}:${state.cvssMetrics[m.key]}`).join("/");

    for (const metric of CVSS_SPEC) {
      const box = el("div", "metric-group");
      box.appendChild(el("div", "metric-title", metric.label));
      const opts = el("div", "metric-opts");
      for (const [code, label] of metric.opts) {
        const btn = el("button", `metric-btn ${state.cvssMetrics[metric.key] === code ? "is-active" : ""}`, `${code}:${label}`);
        btn.type = "button";
        btn.addEventListener("click", () => {
          state.cvssMetrics[metric.key] = code;
          renderCvssCalculator();
        });
        opts.appendChild(btn);
      }
      box.appendChild(opts);
      grid.appendChild(box);
    }
  }

  function renderRepeater() {
    const tabs = $("repeater-case-tabs");
    clearEl(tabs);
    for (const [caseId, data] of Object.entries(BURP_REPLAY_CASES)) {
      const btn = el("button", `pill ${state.repeaterCase === caseId ? "is-active" : ""}`, caseId);
      btn.type = "button";
      btn.addEventListener("click", () => {
        state.repeaterCase = caseId;
        renderRepeater();
      });
      tabs.appendChild(btn);
    }

    const active = BURP_REPLAY_CASES[state.repeaterCase];
    const toggleBtn = $("btn-toggle-fix-mode");
    toggleBtn.textContent = state.repeaterFixedMode ? "STATE: AFTER PHASE 6 FIX (PROTECTED)" : "STATE: BEFORE FIX (VULNERABLE)";
    $("repeater-request").textContent = active.request;
    $("repeater-response").textContent = state.repeaterFixedMode ? active.fixedResponse : active.vulnResponse;
    $("repeater-resp-label").textContent = state.repeaterFixedMode
      ? "HTTP RESPONSE (SIMULATED AFTER PHASE 6 FIX)"
      : "HTTP RESPONSE (BASELINE OBSERVED)";
    $("repeater-verdict").textContent = state.repeaterFixedMode ? active.fixedVerdict : active.vulnVerdict;
  }

  function renderEvidenceGallery() {
    const gallery = $("evidence-gallery");
    clearEl(gallery);
    for (const imgRel of state.overview.evidence_images || []) {
      const card = el("button", "evidence-card");
      card.type = "button";
      const img = document.createElement("img");
      img.src = imgRel;
      img.alt = imgRel;
      card.appendChild(img);
      card.appendChild(el("div", "evidence-cap", imgRel.split("/").pop()));
      card.addEventListener("click", () => openImageModal(imgRel));
      gallery.appendChild(card);
    }
  }

  function openImageModal(imgRel) {
    $("modal-img-title").textContent = imgRel;
    $("modal-img-preview").src = imgRel;
    $("evidence-modal").hidden = false;
  }

  function renderPipeline() {
    const stepper = $("phase-stepper");
    clearEl(stepper);
    for (const p of PHASE_METADATA) {
      const btn = el("button", `phase-node ${state.activeFilePath === p.file ? "is-active" : ""}`);
      btn.type = "button";
      btn.appendChild(el("div", "phase-num", p.num));
      btn.appendChild(el("div", "phase-name", p.name));
      btn.addEventListener("click", () => loadRepoFile(p.file));
      stepper.appendChild(btn);
    }

    const list = $("file-tree-list");
    clearEl(list);
    for (const f of state.overview.phase_files || []) {
      const btn = el("button", `file-item ${state.activeFilePath === f.path ? "is-selected" : ""}`);
      btn.type = "button";
      btn.appendChild(el("div", "phase-num", f.phase));
      btn.appendChild(el("div", "finding-item-title", f.label));
      btn.appendChild(el("div", "card-sub", f.path));
      btn.addEventListener("click", () => loadRepoFile(f.path));
      list.appendChild(btn);
    }
  }

  async function loadRepoFile(relPath) {
    state.activeFilePath = relPath;
    renderPipeline();
    const allowed = (state.overview?.phase_files || []).some((f) => f.path === relPath);
    if (!allowed) {
      $("viewer-filename").textContent = relPath;
      $("viewer-meta").textContent = "Path not in repository allowlist";
      $("code-viewer-pre").textContent = "";
      return;
    }

    if (state.staticMode) {
      const res = await fetch(relPath);
      if (!res.ok) {
        $("viewer-filename").textContent = relPath;
        $("viewer-meta").textContent = `HTTP ${res.status} loading file`;
        $("code-viewer-pre").textContent = "";
        return;
      }
      const text = await res.text();
      const sizeBytes = new Blob([text]).size;
      $("viewer-filename").textContent = relPath;
      $("viewer-meta").textContent = `${text.split(/\r?\n/).length} lines · ${(sizeBytes / 1024).toFixed(1)} KB`;
      $("code-viewer-pre").textContent = text;
      return;
    }

    const res = await fetch(`api/file?path=${encodeURIComponent(relPath)}`);
    const data = await res.json();
    if (!res.ok) {
      $("viewer-filename").textContent = relPath;
      $("viewer-meta").textContent = data.error || "Failed to load file";
      $("code-viewer-pre").textContent = "";
      return;
    }
    $("viewer-filename").textContent = data.path;
    $("viewer-meta").textContent = `${data.line_count} lines · ${(data.size_bytes / 1024).toFixed(1)} KB`;
    $("code-viewer-pre").textContent = data.content;
  }

  function appendTermLine(text, cls = "term-line-info") {
    const term = $("terminal-output");
    term.appendChild(el("div", cls, text));
    term.scrollTop = term.scrollHeight;
  }

  async function runStaticClientChecks(actionName) {
    const started = performance.now();
    const findings = state.overview?.findings || [];

    if (actionName === "generate") {
      const iframe = $("iframe-pdf");
      iframe.src = `08-Final-Report/VAPT-Final-Report.pdf?t=${Date.now()}`;
      appendTermLine("[STATIC MODE] GitHub Pages is read-only static hosting. VAPT-Final-Report.pdf is pre-built by GitHub Actions CI & reloaded.", "term-line-ok");
      return { ok: true };
    }

    let errors = 0;
    const lines = [];
    for (const f of findings) {
      if (f.cvss_vector && f.cvss_vector.startsWith("CVSS:3.1/")) {
        const parsed = parseCvssVector(f.cvss_vector);
        const calc = parsed ? computeCvss31(parsed).score.toFixed(1) : "ERR";
        const ok = calc === String(f.cvss_score);
        if (!ok) errors += 1;
        lines.push(`${f.id}: CVSS ${f.cvss_score} vs computed ${calc} -> ${ok ? "OK" : "MISMATCH"}`);
      } else {
        lines.push(`${f.id}: CVSS ${f.cvss_score} (${f.cvss_vector}) -> OK`);
      }
    }

    if (actionName === "test") {
      for (const img of state.overview?.evidence_images || []) {
        const res = await fetch(img, { method: "HEAD" });
        if (!res.ok) errors += 1;
        lines.push(`Asset ${img} -> HTTP ${res.status}`);
      }
      lines.push("Note: Full 20+ Python backend/PDF tests run automatically in GitHub Actions CI & locally via unittest.");
    }

    const ms = Math.round(performance.now() - started);
    appendTermLine(`[STATIC VERIFY] ${errors === 0 ? "PASS" : "FAIL"} (${ms} ms)`, errors === 0 ? "term-line-ok" : "term-line-err");
    appendTermLine(lines.join("\n"), "term-line-info");
    return { ok: errors === 0 };
  }

  async function runBackendAction(actionName) {
    appendTermLine(`$ exec --action ${actionName}`, "term-line-cmd");
    if (state.staticMode) {
      return runStaticClientChecks(actionName);
    }

    const res = await fetch("api/action", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": getCsrfToken(),
      },
      body: JSON.stringify({ action: actionName }),
    });
    const data = await res.json();
    if (!res.ok) {
      appendTermLine(`[ERROR ${res.status}] ${data.error || "Action rejected"}`, "term-line-err");
      return data;
    }
    const statusCls = data.ok ? "term-line-ok" : "term-line-err";
    appendTermLine(`[EXIT ${data.exit_code}] completed in ${data.duration_ms} ms`, statusCls);
    if (data.stdout) appendTermLine(data.stdout.trim(), "term-line-info");
    if (data.stderr) appendTermLine(data.stderr.trim(), data.ok ? "term-line-ok" : "term-line-err");

    if (actionName === "generate" && data.ok) {
      const iframe = $("iframe-pdf");
      iframe.src = `08-Final-Report/VAPT-Final-Report.pdf?t=${Date.now()}`;
      $("pdf-frame-label").textContent = `08-Final-Report/VAPT-Final-Report.pdf (${(data.pdf_size_bytes / 1024).toFixed(1)} KB · rebuilt)`;
      await refreshOverview();
    }
    return data;
  }

  function handleTerminalCommand(rawCmd) {
    const cmd = rawCmd.trim();
    if (!cmd) return;
    const lower = cmd.toLowerCase();
    appendTermLine(`vapt@ops-deck:~$ ${cmd}`, "term-line-cmd");

    if (lower === "clear") {
      clearEl($("terminal-output"));
      return;
    }
    if (lower === "help") {
      appendTermLine(
        [
          "Available commands:",
          "  status     - Show target metadata & server security posture",
          "  findings   - List VAPT-01..VAPT-07 with CVSS v3.1 scores",
          "  validate   - Run backend JSON schema validation",
          "  test       - Run full 15+ automated unit & security test suite",
          "  build-pdf  - Regenerate 08-Final-Report/VAPT-Final-Report.pdf",
          "  cvss <vec> - Compute score for any CVSS:3.1/... vector",
          "  clear      - Clear console output",
        ].join("\n"),
        "term-line-ok"
      );
      return;
    }
    if (lower === "status") {
      const m = state.overview.metadata;
      appendTermLine(
        `Target: ${m.target_application} (${m.target_url})\nScanners: ${m.scanner_version}\nPosture: ${computePosture()}% | PDF: ${state.overview.artifacts.pdf.size_bytes} bytes`,
        "term-line-info"
      );
      return;
    }
    if (lower === "findings") {
      const lines = state.overview.findings.map((f) => `${f.id} | CVSS ${f.cvss_score} | ${f.severity} | ${f.title}`);
      appendTermLine(lines.join("\n"), "term-line-info");
      return;
    }
    if (lower === "validate") {
      runBackendAction("validate");
      return;
    }
    if (lower === "test") {
      runBackendAction("test");
      return;
    }
    if (lower === "build-pdf") {
      runBackendAction("generate");
      return;
    }
    if (lower.startsWith("cvss ")) {
      const parsed = parseCvssVector(cmd.slice(5).trim());
      if (!parsed) {
        appendTermLine("Invalid vector. Example: cvss CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", "term-line-err");
        return;
      }
      const r = computeCvss31(parsed);
      appendTermLine(`Computed CVSS v3.1 => ${r.score.toFixed(1)} (${r.label}) | ${r.sla}`, "term-line-ok");
      return;
    }
    appendTermLine(`Unknown command '${cmd}'. Type 'help' for commands.`, "term-line-err");
  }

  function renderCommandPalette(query = "") {
    const list = $("cmd-results");
    clearEl(list);
    const q = query.trim().toLowerCase();
    const items = [];

    for (const f of state.overview?.findings || []) {
      items.push({
        title: `${f.id}: ${f.title}`,
        tag: `CVSS ${f.cvss_score}`,
        run: () => { selectFinding(f.id); switchTab("findings"); },
      });
    }
    for (const f of state.overview?.phase_files || []) {
      items.push({
        title: `Open ${f.path}`,
        tag: f.phase,
        run: () => { loadRepoFile(f.path); switchTab("pipeline"); },
      });
    }
    items.push(
      { title: "Run All Automated QA & Security Tests", tag: "ACTION", run: () => { switchTab("terminal"); runBackendAction("test"); } },
      { title: "Validate findings-data.json Schema", tag: "ACTION", run: () => { switchTab("terminal"); runBackendAction("validate"); } },
      { title: "Rebuild VAPT-Final-Report.pdf", tag: "ACTION", run: () => { switchTab("terminal"); runBackendAction("generate"); } },
      { title: "Open Burp Repeater Workbench", tag: "TAB 03", run: () => switchTab("repeater") },
      { title: "Open ZAP & PDF Report Vault", tag: "TAB 05", run: () => switchTab("reports") }
    );

    const filtered = items.filter((it) => !q || `${it.title} ${it.tag}`.toLowerCase().includes(q)).slice(0, 14);
    for (const it of filtered) {
      const btn = el("button", "cmd-row");
      btn.type = "button";
      btn.appendChild(el("span", "", it.title));
      btn.appendChild(el("span", "badge badge-info", it.tag));
      btn.addEventListener("click", () => {
        $("cmd-modal").hidden = true;
        it.run();
      });
      list.appendChild(btn);
    }
  }

  function startBackgroundGrid() {
    const canvas = $("bg-grid-canvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");

    function resize() {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    }
    resize();
    window.addEventListener("resize", resize);

    function frame() {
      state.animFrame += 1;
      const w = canvas.width;
      const h = canvas.height;
      ctx.clearRect(0, 0, w, h);

      ctx.strokeStyle = state.theme === "stealth-amber"
        ? "rgba(251, 191, 36, 0.06)"
        : "rgba(56, 189, 248, 0.06)";
      ctx.lineWidth = 1;
      const step = 44;
      const offset = (state.animFrame * 0.3) % step;

      for (let x = 0; x < w; x += step) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, h);
        ctx.stroke();
      }
      for (let y = offset; y < h; y += step) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(w, y);
        ctx.stroke();
      }

      drawTopologyAndRadar(state.animFrame);
      window.requestAnimationFrame(frame);
    }
    window.requestAnimationFrame(frame);
  }

  async function refreshOverview() {
    let loaded = null;
    try {
      const res = await fetch("api/overview");
      const ctype = res.headers.get("Content-Type") || "";
      if (res.ok && ctype.includes("application/json")) {
        loaded = await res.json();
        state.staticMode = false;
      }
    } catch {
      loaded = null;
    }

    if (!loaded) {
      const staticRes = await fetch("static/overview.json");
      loaded = await staticRes.json();
      state.staticMode = true;
    }

    state.overview = loaded;
    if (state.staticMode) {
      $("badge-csrf").textContent = "MODE: STATIC";
      $("badge-host").textContent = "GITHUB PAGES";
    }

    const meta = state.overview.metadata;
    $("hud-subtitle").textContent =
      `TARGET: ${meta.target_application} (${meta.target_url}) · SCANNERS: ${meta.scanner_version}`;

    const post = state.overview.security_posture;
    const postureCard = $("security-posture-card");
    clearEl(postureCard);
    postureCard.appendChild(el("div", "dossier-label", state.staticMode ? "Static Hosting Security Posture" : "Active Server Hardening"));
    postureCard.appendChild(el("div", "", state.staticMode
      ? "Host: GitHub Pages HTTPS | Read-only static deployment | No server secrets"
      : `Bind: ${post.bind_host} | CSRF: ${post.csrf_protection}`));
    postureCard.appendChild(el("div", "", `CSP: ${post.csp}`));

    renderKpis();
    renderRemediationToggles();
    renderComparisonTable();
    if (!state.selectedFindingId && state.overview.findings.length) {
      state.selectedFindingId = state.overview.findings[0].id;
    }
    renderFindingsList();
    if (state.selectedFindingId) selectFinding(state.selectedFindingId);
    renderEvidenceGallery();
    renderPipeline();
  }

  function bindEvents() {
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("btn-theme-toggle").addEventListener("click", () => {
      state.theme = state.theme === "cyber-noir" ? "stealth-amber" : "cyber-noir";
      document.documentElement.setAttribute("data-theme", state.theme);
      $("btn-theme-toggle").textContent = state.theme === "cyber-noir" ? "THEME: CYBER" : "THEME: AMBER";
    });

    $("btn-scanline-toggle").addEventListener("click", () => {
      state.scanlines = !state.scanlines;
      $("scanline-overlay").classList.toggle("is-off", !state.scanlines);
      $("btn-scanline-toggle").textContent = state.scanlines ? "CRT: ON" : "CRT: OFF";
    });

    $("btn-reset-sim").addEventListener("click", () => {
      state.remediatedIds.clear();
      renderKpis();
      renderRemediationToggles();
      renderComparisonTable();
    });

    document.querySelectorAll("#severity-filters .pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#severity-filters .pill").forEach((b) => b.classList.remove("is-active"));
        btn.classList.add("is-active");
        state.severityFilter = btn.dataset.sev;
        renderFindingsList();
      });
    });

    $("finding-search").addEventListener("input", (evt) => {
      state.searchQuery = evt.target.value;
      renderFindingsList();
    });

    $("btn-toggle-fix-mode").addEventListener("click", () => {
      state.repeaterFixedMode = !state.repeaterFixedMode;
      renderRepeater();
    });

    $("btn-copy-code").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("code-viewer-pre").textContent || "");
        $("btn-copy-code").textContent = "COPIED!";
        setTimeout(() => { $("btn-copy-code").textContent = "COPY CONTENT"; }, 1400);
      } catch {
        $("btn-copy-code").textContent = "COPY FAILED";
      }
    });

    document.querySelectorAll(".vault-actions .pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".vault-actions .pill").forEach((b) => b.classList.remove("is-active"));
        btn.classList.add("is-active");
        const mode = btn.dataset.vault;
        const grid = $("vault-frames");
        grid.className = mode === "split" ? "vault-grid is-split" : "vault-grid is-single";
        $("box-zap").hidden = mode === "pdf";
        $("box-pdf").hidden = mode === "zap";
      });
    });

    $("btn-vault-rebuild").addEventListener("click", () => {
      switchTab("reports");
      runBackendAction("generate");
    });

    document.querySelectorAll(".ops-btn").forEach((btn) => {
      btn.addEventListener("click", () => runBackendAction(btn.dataset.action));
    });

    $("terminal-form").addEventListener("submit", (evt) => {
      evt.preventDefault();
      const input = $("terminal-input");
      handleTerminalCommand(input.value);
      input.value = "";
    });

    $("btn-term-clear").addEventListener("click", () => clearEl($("terminal-output")));
    $("btn-close-img-modal").addEventListener("click", () => { $("evidence-modal").hidden = true; });
    $("btn-close-cmd-modal").addEventListener("click", () => { $("cmd-modal").hidden = true; });
    $("btn-cmd-palette").addEventListener("click", () => {
      renderCommandPalette("");
      $("cmd-modal").hidden = false;
      $("cmd-input").value = "";
      $("cmd-input").focus();
    });
    $("cmd-input").addEventListener("input", (evt) => renderCommandPalette(evt.target.value));

    window.addEventListener("keydown", (evt) => {
      if ((evt.ctrlKey || evt.metaKey) && evt.key.toLowerCase() === "k") {
        evt.preventDefault();
        renderCommandPalette("");
        $("cmd-modal").hidden = false;
        $("cmd-input").value = "";
        $("cmd-input").focus();
      } else if (evt.key === "Escape") {
        $("evidence-modal").hidden = true;
        $("cmd-modal").hidden = true;
      }
    });
  }

  async function init() {
    bindEvents();
    setupTopologyInteraction();
    renderRepeater();
    renderCvssCalculator();
    startBackgroundGrid();
    await refreshOverview();
    await loadRepoFile("README.md");
    appendTermLine("VAPT Tactical Command Deck initialized. Type 'help' to run live verification commands.", "term-line-ok");
  }

  document.addEventListener("DOMContentLoaded", init);
})();
