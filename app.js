(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const STORAGE_KEY = "dli.local.history.v2";
  const THEME_KEY = "dli.workspace.theme.v1";
  const API_BASE_URL = "";
  const pages = ["overview", "inspect", "history", "intelligence", "settings", "help"];
  const sidebar = $("#sidebar");
  const menuButton = $("#menuButton");
  const overlay = $("#sidebarOverlay");
  let historyItems = readHistory();
  let lastMenuFocus = null;

  if ("serviceWorker" in navigator && window.isSecureContext) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("/sw.js", { scope: "/" })
        .catch(() => showToast("Offline app support could not be enabled in this browser."));
    }, { once: true });
  }

  function readHistory() {
    try {
      const value = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
      return Array.isArray(value) ? value.slice(0, 50) : [];
    } catch { return []; }
  }

  function persistHistory() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(historyItems));
      return true;
    } catch {
      showToast("Browser storage is unavailable. This change may not persist.");
      return false;
    }
  }

  function showToast(message) {
    const toast = $("#toast");
    toast.textContent = message;
    toast.classList.add("show");
    clearTimeout(showToast.timer);
    showToast.timer = setTimeout(() => toast.classList.remove("show"), 2600);
  }

  function isMobileDrawer() {
    return window.matchMedia("(max-width: 720px)").matches;
  }

  function openMenu() {
    if (!isMobileDrawer()) return;
    lastMenuFocus = document.activeElement;
    sidebar.classList.add("open");
    overlay.classList.add("visible");
    document.body.classList.add("drawer-open");
    menuButton.setAttribute("aria-expanded", "true");
    menuButton.setAttribute("aria-label", "Close navigation");
    const firstLink = sidebar.querySelector(".nav-link");
    if (firstLink) firstLink.focus({ preventScroll: true });
  }

  function closeMenu({ restoreFocus = true } = {}) {
    sidebar.classList.remove("open");
    overlay.classList.remove("visible");
    document.body.classList.remove("drawer-open");
    menuButton.setAttribute("aria-expanded", "false");
    menuButton.setAttribute("aria-label", "Open navigation");
    if (restoreFocus && isMobileDrawer() && lastMenuFocus) {
      lastMenuFocus.focus({ preventScroll: true });
    }
    lastMenuFocus = null;
  }

  function setRoute(page) {
    const nextHash = "#" + page;
    if (window.location.hash !== nextHash) {
      window.history.pushState({ page }, "", nextHash);
    }
  }

  function navigate(page) {
    if (!pages.includes(page)) page = "overview";
    $$(".page").forEach(section => {
      section.classList.toggle("active", section.id === "page-" + page);
    });
    $$(".nav-link[data-page]").forEach(link => {
      const active = link.dataset.page === page;
      link.classList.toggle("active", active);
      if (active) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    });
    const labels = {
      overview: "Overview",
      inspect: "Inspect a link",
      history: "Scan history",
      intelligence: "Threat intelligence",
      settings: "Settings",
      help: "Help & guidance"
    };
    $("#crumb").textContent = labels[page];
    closeMenu({ restoreFocus: false });
    window.scrollTo({ top: 0, behavior: "smooth" });
    if (page === "history") renderHistory();
    if (page === "overview") renderRecent();
  }

  function parseLocalUrl(raw) {
    let parsed;
    try { parsed = new URL(String(raw).trim()); }
    catch { throw new Error("Enter a complete, valid URL such as https://example.com."); }
    if (!["http:", "https:"].includes(parsed.protocol)) {
      throw new Error("Only HTTP and HTTPS URLs are accepted.");
    }
    if (!parsed.hostname || parsed.username || parsed.password) {
      throw new Error("The URL must contain a hostname and must not contain embedded credentials.");
    }
    return parsed;
  }

  function inspect(raw) {
    const parsed = parseLocalUrl(raw);
    const item = {
      id: (typeof crypto !== "undefined" && crypto.randomUUID) ? crypto.randomUUID() : String(Date.now()) + Math.random().toString(16).slice(2),
      host: parsed.hostname,
      protocol: parsed.protocol.slice(0, -1).toUpperCase(),
      path: parsed.pathname || "/",
      queryPresent: Boolean(parsed.search),
      time: new Date().toISOString(),
      status: "SCAN RUNNING"
    };
    historyItems.unshift(item);
    historyItems = historyItems.slice(0, 50);
    persistHistory();
    return item;
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, char =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char])
    );
  }

  function openStatusDetails(title, state, message, meta = "") {
    let dialog = $("#statusDetailsDialog");
    if (!dialog) {
      dialog = document.createElement("dialog");
      dialog.id = "statusDetailsDialog";
      dialog.className = "status-details-dialog";
      dialog.innerHTML = '<div class="status-dialog-head"><div><p class="eyebrow">STATUS EXPLANATION</p><h2 id="statusDialogTitle"></h2></div><button type="button" class="status-dialog-close" aria-label="Close details">×</button></div><span id="statusDialogState" class="status-dialog-state"></span><p id="statusDialogMessage" class="status-dialog-message"></p><p id="statusDialogMeta" class="status-dialog-meta"></p><div class="status-dialog-actions"><button type="button" class="primary-button status-dialog-dismiss">Close</button></div>';
      document.body.appendChild(dialog);
    }
    if (dialog.dataset.eventsBound !== "true") {
      dialog.querySelectorAll(".status-dialog-close,.status-dialog-dismiss").forEach(button =>
        button.addEventListener("click", () => dialog.close())
      );
      dialog.addEventListener("click", event => {
        if (event.target === dialog) dialog.close();
      });
      dialog.dataset.eventsBound = "true";
    }
    $("#statusDialogTitle", dialog).textContent = title;
    $("#statusDialogState", dialog).textContent = state;
    $("#statusDialogState", dialog).className = "status-dialog-state " + (/available|completed|active/i.test(state) ? "is-available" : "is-unavailable");
    $("#statusDialogMessage", dialog).textContent = message;
    $("#statusDialogMeta", dialog).textContent = meta;
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
  }

  document.addEventListener("click", event => {
    const trigger = event.target.closest(".status-detail-trigger, .engine-detail-trigger");
    if (!trigger) return;
    openStatusDetails(
      trigger.dataset.statusTitle || "Analysis engine",
      trigger.dataset.statusState || "Status unavailable",
      trigger.dataset.statusMessage || "No additional explanation was provided by the service.",
      trigger.dataset.statusMeta || ""
    );
  });

  function resultMarkup(item, scan = null) {
    if (!scan) {
      return `<div class="result-card">
        <div class="result-title"><strong>Local URL parsing completed</strong><span class="status-pill warning">SCAN NOT RUN</span></div>
        <div class="result-warning">The DLI scan API did not respond. No security scan result is available.</div>
      </div>`;
    }
    const findings = Array.isArray(scan.findings) ? scan.findings : [];
    const assessment = scan.riskAssessment || { score: scan.riskScore, level: "UNSCORABLE", label: "Risk assessment unavailable", breakdown: [], topFactors: [] };
    const report = scan.report || {};
    const scoreText = assessment.score === null || assessment.score === undefined ? "N/A" : String(assessment.score) + "/100";
    const riskLevel = String(assessment.level || "UNSCORABLE").toLowerCase();
    const breakdownMarkup = (Array.isArray(assessment.breakdown) ? assessment.breakdown : []).map(part => {
      const value = Math.max(0, Math.min(100, Number(part.score) || 0));
      return `<div class="risk-breakdown-row">
        <div class="risk-breakdown-label"><strong>${escapeHtml(part.category)}</strong><b>${value}</b></div>
        <div class="risk-breakdown-track"><span style="width:${value}%"></span></div>
        <small class="muted">${escapeHtml((Array.isArray(part.findingCodes) ? part.findingCodes : []).join(", "))}</small>
      </div>`;
    }).join("") || '<p class="muted">No weighted indicators were recorded.</p>';
    const findingMarkup = findings.map(finding =>
      `<div class="provider-row"><span><strong>${escapeHtml(finding.title)}</strong><br><small class="muted">${escapeHtml(finding.detail)}</small></span><b>${escapeHtml(String(finding.severity).toUpperCase())}</b></div>`
    ).join("");
    const listMarkup = items => (Array.isArray(items) && items.length)
      ? `<ul>${items.map(value => `<li>${escapeHtml(value)}</li>`).join("")}</ul>`
      : '<p class="muted">None recorded.</p>';
    const coverage = report.coverage || {};
    const reportEvidence = Array.isArray(report.findingEvidence) ? report.findingEvidence : [];
    const browser = scan.browserInspection && typeof scan.browserInspection === "object" ? scan.browserInspection : null;
    const browserStatus = String(browser?.status || "NOT_CONFIGURED");
    const browserCompleted = browserStatus === "COMPLETED";
    const browserIndicators = browser?.indicators || {};
    const browserRows = [
      ["DNS validation", browser?.dns || "NOT_PERFORMED"],
      ["HTTP retrieval", browser?.http || "NOT_PERFORMED"],
      ["TLS certificate", browser?.tls || "NOT_PERFORMED"],
      ["Redirects followed", Number(browser?.redirects) || 0],
      ["Final hostname", browser?.finalHostname || "—"],
      ["HTTP status", browser?.statusCode ?? "—"],
      ["Password fields", Number(browserIndicators.passwordFields) || 0],
      ["Forms", Number(browserIndicators.forms) || 0],
      ["External form actions", Number(browserIndicators.externalFormActions) || 0],
      ["External links", Number(browserIndicators.externalLinks) || 0],
      ["Iframes", Number(browserIndicators.iframeCount) || 0],
      ["Scripts", Number(browserIndicators.scriptCount) || 0]
    ];
    const browserMarkup = `<section class="browser-inspection-card" aria-label="Isolated browser inspection">
      <div class="result-title"><strong>Isolated browser inspection</strong><span class="status-pill ${browserCompleted ? "success" : "warning"}">${escapeHtml(browserStatus.replaceAll("_", " "))}</span></div>
      <p class="muted">${browserCompleted
        ? "The destination was opened through the controlled HTTPS egress proxy. This is a bounded page snapshot, not a malware verdict."
        : browserStatus === "NOT_CONFIGURED"
          ? "The isolated browser worker is not connected to this deployment. Only offline URL analysis was performed."
          : "The browser worker did not complete this inspection. Offline URL analysis remains available; no successful page inspection is claimed."}</p>
      <div class="result-grid">${browserRows.map(([label, value]) => `<span>${escapeHtml(String(label))}</span><span>${escapeHtml(String(value))}</span>`).join("")}
        <span>Browser sandbox</span><span>${escapeHtml(browser?.browserSandbox || "NOT_REPORTED")}</span>
        <span>Page title</span><span>${escapeHtml(browser?.pageTitle || "—")}</span>
      </div>
      ${Array.isArray(browser?.limitations) && browser.limitations.length
        ? `<div class="browser-limitations"><strong>Inspection limitations</strong>${listMarkup(browser.limitations)}</div>`
        : ""}
      ${browser?.code ? `<p class="result-warning">Worker status: ${escapeHtml(browser.code)}</p>` : ""}
    </section>`;
    const evidenceMarkup = reportEvidence.map(entry =>
      `<div class="report-evidence-item"><strong>${escapeHtml(entry.ruleCode)} · ${escapeHtml(entry.title)}</strong><small class="muted">Engine: ${escapeHtml(entry.engineId || "static-url-rules")}</small><p>${escapeHtml(entry.explanation)}</p></div>`
    ).join("");
    return `<div class="result-card">
      <div class="result-title"><strong>DLI multi-engine analysis completed</strong><span class="status-pill warning">LIMITED ANALYSIS</span></div>
      <section class="risk-assessment-card risk-${escapeHtml(riskLevel)}" aria-label="Risk assessment">
        <div class="risk-assessment-main">
          <div><small>OVERALL RISK SCORE</small><div class="risk-score-value">${escapeHtml(scoreText)}</div></div>
          <div class="risk-level-label">${escapeHtml(assessment.label || "Assessment unavailable")}</div>
        </div>
        <p>${escapeHtml(report.summary?.statement || "This is a limited offline heuristic assessment. A low score does not prove safety.")}</p>
        <div class="risk-assessment-meta">
          <span>${findings.length} findings</span>
          <span>${Number(report.summary?.completedEngines ?? 0)} engines completed</span>
          <span>Confidence: LIMITED</span>
        </div>
      </section>
      <div class="result-grid">
        <span>Verdict</span><strong>${escapeHtml(String(scan.verdict || "UNKNOWN").replaceAll("_", " "))}</strong>
        <span>Hostname</span><span>${escapeHtml(scan.destination?.hostname || item.host)}</span>
        <span>Analysis mode</span><span>${browserCompleted ? "Offline URL + isolated browser" : "Offline multi-engine analysis"}</span>
        <span>Scoring model</span><span>${escapeHtml(assessment.model || "Not available")}</span>
      </div>
      ${browserMarkup}
      <p class="muted">The numeric risk score is calculated from URL-level indicators. Browser evidence is displayed separately and is not included in that score.</p>
      <h3>Risk score breakdown</h3>
      <div class="risk-breakdown-list">${breakdownMarkup}</div>
      <h3>Analysis engines</h3>
      <div class="engine-card-grid">${(Array.isArray(scan.analysisEngines) ? scan.analysisEngines : []).map(engine => {
        const findingCount = Number(engine.findingCount) || 0;
        const completed = /completed|success|passed|active/i.test(String(engine.status));
        const stateClass = completed ? "engine-state-complete" : "engine-state-other";
        const description = engine.description || (findingCount === 0 ? "Check completed — no matching indicators found." : "Check completed — review detected indicators.");
        const detail = engine.description || (findingCount === 0 ? "This engine completed its check and reported zero findings. Zero findings means this detector did not identify a matching indicator in the submitted URL; it does not prove the URL or website is safe." : "This engine evaluated its assigned URL indicators. Review the findings and analysis scope before interpreting the result.");
        return `<button type="button" class="engine-card engine-detail-trigger" data-status-title="${escapeHtml(engine.name)}" data-status-state="${escapeHtml(engine.status)}" data-status-message="${escapeHtml(detail)}" data-status-meta="Engine ID: ${escapeHtml(engine.id)} · Version: ${escapeHtml(engine.version)} · Findings: ${escapeHtml(String(engine.findingCount))}">
          <span class="engine-card-top"><span class="engine-card-icon" aria-hidden="true">◎</span><span class="engine-state ${stateClass}">${escapeHtml(engine.status)}</span></span>
          <strong class="engine-card-name">${escapeHtml(engine.name)}</strong>
          <span class="engine-card-description">${escapeHtml(description)}</span>
          <span class="engine-card-footer"><span>v${escapeHtml(engine.version)} · ${escapeHtml(engine.id)}</span><b>${findingCount} findings</b></span>
          <span class="engine-card-open">View engine details →</span>
        </button>`;
      }).join("") || '<p class="muted">No engine status data was returned for this scan.</p>'}</div>
      <h3>Findings and rule evidence</h3>
      <div class="history-table">${findingMarkup || '<p class="muted">No findings were returned.</p>'}</div>
      <details class="scan-report-details">
        <summary>Open detailed scan report <span>Report ${escapeHtml(report.version || "unavailable")}</span></summary>
        <div class="scan-report-content">
          <div class="report-two-column">
            <section><h4>Checks performed</h4>${listMarkup(coverage.performed)}</section>
            <section><h4>Not performed</h4>${listMarkup(coverage.notPerformed)}</section>
            <section><h4>Not configured</h4>${listMarkup(coverage.notConfigured)}</section>
            <section><h4>Recommended actions</h4>${listMarkup(report.recommendations)}</section>
          </div>
          <h4>Finding evidence</h4>
          <div class="report-evidence-list">${evidenceMarkup || '<p class="muted">No rule evidence was recorded.</p>'}</div>
          <h4>Assessment limitations</h4>${listMarkup(report.limitations)}
          <p class="report-generated">Generated: ${escapeHtml(report.generatedAt ? formatDate(report.generatedAt) : "Unknown")}</p>
        </div>
      </details>
      <div class="result-warning"><strong>Important:</strong> The numeric score is a deterministic heuristic, not a probability of compromise or a safety certification. Browser inspection, when completed, is a bounded snapshot and does not prove that a page is safe.</div>
    </div>`;
  }

  function scanSkeletonMarkup() {
    return `<div class="scan-skeleton" role="status" aria-live="polite" aria-label="Loading scan results">
      <div class="skeleton-heading"><span class="skeleton-line skeleton-title"></span><span class="skeleton-pill"></span></div>
      <div class="skeleton-summary">
        <span class="skeleton-line"></span><span class="skeleton-line short"></span>
        <span class="skeleton-line"></span><span class="skeleton-line medium"></span>
        <span class="skeleton-line"></span><span class="skeleton-line short"></span>
      </div>
      <div class="skeleton-section"></div>
      <div class="skeleton-row"><span></span><i></i></div>
      <div class="skeleton-row"><span></span><i></i></div>
      <div class="skeleton-row"><span></span><i></i></div>
      <p class="skeleton-caption">Checking URL indicators and browser inspection availability…</p>
    </div>`;
  }

  function scanSpinnerMarkup() {
    return `<div class="scan-loading-intro" role="status" aria-live="polite">
      <span class="loading-spinner" aria-hidden="true"></span>
      <strong>Starting secure inspection…</strong>
      <small>Preparing the DLI analysis request</small>
    </div>`;
  }

  async function runForm(input, output) {
    let skeletonTimer;
    let timeout;
    let item = null;
    try {
      const parsed = parseLocalUrl(input.value);
      item = {
        id: (typeof crypto !== "undefined" && crypto.randomUUID) ? crypto.randomUUID() : String(Date.now()) + Math.random().toString(16).slice(2),
        host: parsed.hostname,
        protocol: parsed.protocol.slice(0, -1).toUpperCase(),
        path: "[path-redacted]",
        queryPresent: Boolean(parsed.search),
        time: new Date().toISOString(),
        status: "SCAN RUNNING"
      };
      historyItems.unshift(item);
      historyItems = historyItems.slice(0, 50);
      persistHistory();
      updateDashboard();

      output.setAttribute("aria-busy", "true");
      output.innerHTML = scanSpinnerMarkup();
      skeletonTimer = setTimeout(() => {
        output.innerHTML = scanSkeletonMarkup();
      }, 500);

      const controller = new AbortController();
      timeout = setTimeout(() => controller.abort(), 28_000);
      const response = await fetch(API_BASE_URL + "/api/v1/urls/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: input.value }),
        signal: controller.signal
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || !["DLI_STATIC_HEURISTIC", "DLI_LIVE_NETWORK"].includes(payload.engine)) {
        throw new Error(payload.error || "DLI scan engine unavailable");
      }
      output.innerHTML = resultMarkup(item, payload);
      const browserCompleted = payload.browserInspection?.status === "COMPLETED";
      const assessment = payload.riskAssessment || {};
      item.scanLevel = assessment.level || null;
      item.riskScore = assessment.score !== null && assessment.score !== undefined && Number.isFinite(Number(assessment.score)) ? Number(assessment.score) : null;
      item.findingsCount = Array.isArray(payload.findings) ? payload.findings.length : 0;
      item.engineCount = Array.isArray(payload.analysisEngines) ? payload.analysisEngines.length : 0;
      item.browserStatus = payload.browserInspection?.status || "NOT_CONFIGURED";
      item.verdict = payload.verdict || "UNKNOWN";
      item.status = browserCompleted ? "BROWSER INSPECTED" : "STATIC SCAN";
      persistHistory();
      updateDashboard();
      showToast(browserCompleted ? "DLI browser inspection completed." : "DLI offline URL scan completed.");
    } catch (error) {
      if (!item) {
        output.innerHTML = `<div class="result-warning">${escapeHtml(error.message || "Enter a valid HTTP or HTTPS URL.")}</div>`;
      } else {
        item.status = error?.name === "AbortError" ? "SCAN TIMED OUT" : "SCAN FAILED";
        persistHistory();
        updateDashboard();
        output.innerHTML = resultMarkup(item);
        showToast(item.status === "SCAN TIMED OUT"
          ? "The scan timed out. No result was produced."
          : "The scan failed. No result was produced.");
      }
    } finally {
      clearTimeout(skeletonTimer);
      clearTimeout(timeout);
      output.removeAttribute("aria-busy");
    }
  }

  function formatDate(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "Unknown date" : date.toLocaleString();
  }

  function renderRecent() {
    const target = $("#recentList");
    if (!historyItems.length) {
      target.className = "empty-state";
      target.textContent = "No URL checks yet. Start by reviewing a URL above.";
      return;
    }
    target.className = "history-table";
    target.innerHTML = historyItems.slice(0, 4).map(item =>
      `<div class="provider-row"><span>${escapeHtml(item.host)}</span><span class="muted">${escapeHtml(formatDate(item.time))}</span><b class="muted">${escapeHtml(item.status || "Not inspected")}</b></div>`
    ).join("");
  }

  function renderHistory() {
    const target = $("#historyList");
    if (!historyItems.length) {
      target.className = "empty-state";
      target.textContent = "No local URL-check history.";
      return;
    }
    target.className = "history-table";
    target.innerHTML = historyItems.map(item =>
      `<div class="provider-row"><span><strong>${escapeHtml(item.host)}</strong><br><small class="muted">${escapeHtml(item.protocol)} · ${escapeHtml(formatDate(item.time))}</small></span><b class="muted">${escapeHtml(item.status || "Not inspected")}</b></div>`
    ).join("");
  }

  function renderOverviewAnalytics() {
    const highRisk = historyItems.filter(item => /HIGH|CRITICAL|SEVERE/i.test(String(item.scanLevel || ""))).length;
    const assessed = historyItems.filter(item => ["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(String(item.scanLevel || "").toUpperCase())).length;
    const browser = historyItems.filter(item => item.browserStatus === "COMPLETED").length;
    const failed = historyItems.filter(item => /FAILED|TIMED OUT/.test(String(item.status || ""))).length;
    const highRiskValue = $("#metricHighRisk");
    const riskFoot = $("#metricRiskFoot");
    if (highRiskValue) highRiskValue.textContent = assessed ? String(highRisk) : "—";
    if (riskFoot) riskFoot.textContent = assessed ? highRisk + " of " + assessed + " scored assessments" : "No saved assessment data";
    const browserValue = $("#metricBrowser");
    const failedValue = $("#metricFailed");
    if (browserValue) browserValue.textContent = String(browser);
    if (failedValue) failedValue.textContent = String(failed);

    const chart = $("#activityChart");
    if (chart) {
      const now = new Date();
      const days = Array.from({ length: 7 }, (_, index) => {
        const date = new Date(now);
        date.setHours(0, 0, 0, 0);
        date.setDate(date.getDate() - (6 - index));
        const key = date.toLocaleDateString();
        const count = historyItems.filter(item => {
          const time = new Date(item.time);
          return !Number.isNaN(time.getTime()) && time.toLocaleDateString() === key;
        }).length;
        return { date, count };
      });
      const max = Math.max(1, ...days.map(day => day.count));
      chart.innerHTML = days.some(day => day.count)
        ? '<div class="activity-bars">' + days.map(day => {
            const height = Math.max(4, Math.round((day.count / max) * 100));
            return '<div class="activity-day"><div class="activity-track"><span class="activity-fill" style="height:' + height + '%"></span></div><strong>' + day.count + '</strong><small>' + escapeHtml(day.date.toLocaleDateString(undefined, { weekday: "short" })) + '</small></div>';
          }).join("") + '</div><div class="chart-caption"><span>Scans per day</span><strong>' + days.reduce((sum, day) => sum + day.count, 0) + ' scans</strong></div>'
        : '<p class="empty-state">No scan activity recorded in the last 7 days.</p>';
    }

    const distribution = $("#riskDistribution");
    if (distribution) {
      const levels = [
        { key: "CRITICAL", label: "Critical" },
        { key: "HIGH", label: "High" },
        { key: "MEDIUM", label: "Medium" },
        { key: "LOW", label: "Low" }
      ];
      const counts = levels.map(level => ({
        ...level,
        count: historyItems.filter(item => String(item.scanLevel || "").toUpperCase().includes(level.key)).length
      }));
      distribution.innerHTML = assessed
        ? counts.map(level => '<div class="risk-dist-row"><span>' + level.label + '</span><div class="risk-dist-track"><i class="risk-dist-fill risk-' + level.key.toLowerCase() + '" style="width:' + Math.round((level.count / assessed) * 100) + '%"></i></div><strong>' + level.count + '</strong></div>').join("") + '<div class="risk-dist-total">' + assessed + ' scored assessments</div>'
        : '<p class="empty-state">No assessment data available yet. Run a URL scan to populate this view.</p>';
    }
  }

  function updateDashboard() {
    $("#metricTotal").textContent = String(historyItems.length);
    renderOverviewAnalytics();
    renderRecent();
  }

  function updateApiStatus(payload) {
    const connected = payload?.status === "ok";
    const status = $("#apiConnectionStatus");
    const engine = $("#engineStatus");
    const detail = $("#engineStatusDetail");
    const mode = $("#systemModePill");
    const sidebarStatus = $("#sidebarEngineStatus");
    const sidebarTag = $("#sidebarEngineTag");
    const scanState = $("#urlAnalysisStatus");
    const scanIcon = $("#urlAnalysisStatusIcon");
    const scanTrigger = $("#urlAnalysisStatusTrigger");
    if (sidebarStatus) sidebarStatus.textContent = connected ? "API health confirmed" : "API unavailable";
    if (sidebarTag) sidebarTag.textContent = connected ? "ONLINE" : "OFFLINE";
    if (scanState) scanState.textContent = connected ? "API reachable" : "Unavailable";
    if (scanIcon) { scanIcon.textContent = connected ? "✓" : "–"; scanIcon.className = connected ? "status-check" : "status-pending"; }
    if (scanTrigger) scanTrigger.dataset.statusState = connected ? "API reachable" : "Unavailable";
    if (status) {
      status.textContent = connected ? "DLI API · CONNECTED" : "DLI API · UNAVAILABLE";
      status.classList.toggle("is-online", connected);
      status.classList.toggle("is-offline", !connected);
    }
    if (engine) {
      engine.textContent = connected ? "API connected" : "Unavailable";
      engine.classList.toggle("metric-offline", !connected);
      engine.classList.toggle("metric-online", connected);
    }
    if (detail) detail.textContent = connected ? "Health endpoint responded successfully" : "API connection could not be confirmed";
    if (mode) {
      mode.textContent = connected ? "API connected" : "API unavailable";
      mode.classList.toggle("success", connected);
      mode.classList.toggle("warning", !connected);
    }
  }

  $("#quickForm").addEventListener("submit", event => {
    event.preventDefault();
    $("#inspectUrl").value = $("#quickUrl").value;
    setRoute("inspect");
    navigate("inspect");
    runForm($("#inspectUrl"), $("#inspectionResult"));
  });

  const cloudScanForm = $("#cloudScanForm");
  if (cloudScanForm) {
    cloudScanForm.addEventListener("submit", async event => {
      event.preventDefault();
      const urlInput = $("#cloudScanUrl");
      const tokenInput = $("#cloudScanToken");
      const submitButton = $("#cloudScanSubmit");
      const output = $("#cloudScanResult");
      let parsed;
      try { parsed = new URL(urlInput.value.trim()); }
      catch { output.textContent = "Enter a valid HTTPS URL."; return; }
      if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.port) {
        output.textContent = "Only HTTPS URLs on the standard port are accepted. Embedded credentials are not allowed.";
        return;
      }
      if (tokenInput.value.length < 32) {
        output.textContent = "The dashboard access token must contain at least 32 characters.";
        return;
      }
      submitButton.disabled = true;
      submitButton.textContent = "Queueing scan…";
      output.textContent = "Sending a protected request to DLI. The browser scan runs on a temporary GitHub-hosted runner.";
      try {
        const response = await fetch("/api/v1/browser-scans/dispatch", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-DLI-Scan-Token": tokenInput.value
          },
          body: JSON.stringify({ url: parsed.toString() }),
          signal: AbortSignal.timeout(15000)
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) {
          const messages = {
            401: "Access token was not accepted.",
            403: "This hostname is not approved for scanning.",
            422: "The URL failed the HTTPS target policy.",
            429: "Too many scan requests. Wait before trying again.",
            502: "GitHub Actions could not accept the scan request.",
            503: "Cloud browser scan setup is not complete on the DLI server yet. Standard URL analysis is still available."
          };
          throw new Error(messages[response.status] || "The scan request could not be queued.");
        }
        output.replaceChildren();
        const status = document.createElement("strong");
        status.textContent = "Browser scan queued";
        const detail = document.createElement("p");
        detail.textContent = "Approved hostname: " + payload.targetHostname + (payload.workflowRunId ? " · Run #" + payload.workflowRunId : "");
        const link = document.createElement("a");
        link.href = payload.workflowUrl || "https://github.com/9r569/deep-link-intelligence/actions/workflows/manual-browser-scan.yml";
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = payload.workflowRunId ? "Open GitHub Actions run" : "Open browser scan workflow";
        output.append(status, detail, link);
        tokenInput.value = "";
        showToast("Cloud browser scan queued.");
      } catch (error) {
        output.textContent = error.message || "Unable to queue the browser scan.";
      } finally {
        submitButton.disabled = false;
        submitButton.textContent = "Start browser scan";
      }
    });
  }

  $("#inspectForm").addEventListener("submit", event => {
    event.preventDefault();
    runForm($("#inspectUrl"), $("#inspectionResult"));
  });

  $$("[data-page]").forEach(link => link.addEventListener("click", event => {
    event.preventDefault();
    const page = link.dataset.page;
    setRoute(page);
    navigate(page);
  }));

  $$("[data-go]").forEach(button => button.addEventListener("click", () => {
    const page = button.dataset.go;
    setRoute(page);
    navigate(page);
  }));

  window.addEventListener("popstate", () => navigate(location.hash.slice(1) || "overview"));
  menuButton.addEventListener("click", () => {
    sidebar.classList.contains("open") ? closeMenu() : openMenu();
  });
  overlay.addEventListener("click", () => closeMenu());
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && sidebar.classList.contains("open")) {
      closeMenu();
    }
  });
  window.addEventListener("resize", () => {
    if (!isMobileDrawer()) closeMenu({ restoreFocus: false });
  });

  $("#themeButton").addEventListener("click", () => {
    const dark = document.body.classList.toggle("dark-theme");
    try { localStorage.setItem(THEME_KEY, dark ? "dark" : "light"); }
    catch { showToast("Theme changed, but browser storage is unavailable."); }
  });

  $("#clearHistory").addEventListener("click", () => {
    if (!historyItems.length) return showToast("There is no history to clear.");
    if (!window.confirm("Clear all locally saved URL-check history from this browser?")) return;
    historyItems = [];
    persistHistory();
    renderHistory();
    updateDashboard();
    showToast("Local history cleared.");
  });

  $("#clearData").addEventListener("click", () => {
    if (!window.confirm("Delete all locally saved URL-check history from this browser?")) return;
    historyItems = [];
    persistHistory();
    updateDashboard();
    renderHistory();
    showToast("Local inspection data deleted.");
  });

  try {
    if (localStorage.getItem(THEME_KEY) === "dark") document.body.classList.add("dark-theme");
  } catch { /* Theme preference remains session-only when storage is blocked. */ }

  updateDashboard();
  navigate(location.hash.slice(1) || "overview");

  // Keep the branded startup screen visible until the same-origin API responds.
  // /api/health checks process liveness only; database readiness is not required
  // to open the workspace.
  const startupScreen = $("#startupScreen");
  if (startupScreen) {
    const startupStatus = $("#startupStatus");
    const startupDetail = $("#startupDetail");
    const startupActions = $("#startupActions");
    const startupRetry = $("#startupRetry");
    const startupContinue = $("#startupContinue");
    const startedAt = Date.now();
    let startupFinished = false;
    let apiReady = false;

    function revealWorkspace(mode) {
      if (startupFinished) return;
      startupFinished = true;
      if (startupStatus) {
        startupStatus.textContent = mode === "online" ? "DLI services connected" : "Opening limited workspace";
      }
      if (startupDetail) {
        startupDetail.textContent = mode === "online"
          ? "Connection established. Preparing your workspace..."
          : "The API is still unavailable. You can use local workspace features and retry later.";
      }
      startupScreen.classList.add("startup-screen-hidden");
      document.body.classList.add("app-ready");
      window.setTimeout(() => startupScreen.remove(), 420);
    }

    if (startupRetry) {
      startupRetry.addEventListener("click", () => window.location.reload());
    }
    if (startupContinue) {
      startupContinue.addEventListener("click", () => revealWorkspace("limited"));
    }

    async function waitForApi() {
      while (!startupFinished) {
        const controller = new AbortController();
        const timeoutId = window.setTimeout(() => controller.abort(), 7000);
        try {
          const response = await fetch("/api/health", {
            method: "GET",
            cache: "no-store",
            headers: { "Accept": "application/json" },
            signal: controller.signal
          });
          const payload = await response.json().catch(() => ({}));
          if (response.ok && payload.status === "ok") {
            updateApiStatus(payload);
            apiReady = true;
            if (startupStatus) startupStatus.textContent = "DLI services connected";
            if (startupDetail) startupDetail.textContent = "Connection established. Finishing startup animation...";
            return;
          }
          throw new Error("API health check returned an unavailable status.");
        } catch {
          updateApiStatus(null);
          if (startupFinished) return;
          const elapsedSeconds = Math.floor((Date.now() - startedAt) / 1000);
          if (startupStatus) startupStatus.textContent = "Waking up DLI services...";
          if (startupDetail) {
            startupDetail.textContent = elapsedSeconds < 20
              ? "Establishing a secure connection to the DLI API."
              : "The server is taking longer than usual to respond. The connection will keep retrying.";
          }
          if (elapsedSeconds >= 30 && startupActions) startupActions.hidden = false;
        } finally {
          window.clearTimeout(timeoutId);
        }
        if (!startupFinished) {
          await new Promise(resolve => window.setTimeout(resolve, 2500));
        }
      }
    }

    // Keep the branded intro visible for six seconds, including its 380ms fade-out.
    // If Render is still waking, reveal the local workspace instead of blocking the user.
    window.setTimeout(() => revealWorkspace(apiReady ? "online" : "limited"), 5620);
    waitForApi();
  }
})();