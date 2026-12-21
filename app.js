(() => {
  "use strict";
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const STORAGE_KEY = "dli.preview.history.v1";
  const pages = ["overview", "inspect", "history", "intelligence", "settings", "help"];
  let historyItems = readHistory();

  function readHistory() {
    try {
      const value = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
      return Array.isArray(value) ? value.slice(0, 50) : [];
    } catch { return []; }
  }
  function saveHistory() {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(historyItems)); }
    catch { showToast("Browser storage is unavailable."); }
    updateDashboard();
  }
  function showToast(message) {
    const toast = $("#toast");
    toast.textContent = message;
    toast.classList.add("show");
    clearTimeout(showToast.timer);
    showToast.timer = setTimeout(() => toast.classList.remove("show"), 2600);
  }
  function navigate(page) {
    if (!pages.includes(page)) page = "overview";
    $$(".page").forEach(section => section.classList.toggle("active", section.id === "page-" + page));
    $$(".nav-link[data-page]").forEach(link => link.classList.toggle("active", link.dataset.page === page));
    $("#crumb").textContent = page === "help" ? "Help & guidance" : page === "inspect" ? "Inspect a link" : page === "history" ? "Scan history" : page === "intelligence" ? "Threat intelligence" : page === "settings" ? "Settings" : "Overview";
    $("#sidebar").classList.remove("open");
    window.scrollTo({top:0,behavior:"smooth"});
    if (page === "history") renderHistory();
    if (page === "overview") renderRecent();
  }
  function parseLocalUrl(raw) {
    let parsed;
    try { parsed = new URL(raw.trim()); }
    catch { throw new Error("Enter a complete, valid URL such as https://example.com."); }
    if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Only HTTP and HTTPS URLs are accepted in this preview.");
    if (!parsed.hostname || parsed.username || parsed.password) throw new Error("The URL must contain a hostname and must not contain embedded credentials.");
    return parsed;
  }
  function inspect(raw) {
    const parsed = parseLocalUrl(raw);
    const item = {
      id: (typeof crypto !== "undefined" && crypto.randomUUID) ? crypto.randomUUID() : String(Date.now()) + Math.random().toString(16).slice(2),
      url: parsed.href,
      host: parsed.hostname,
      protocol: parsed.protocol.replace(":", "").toUpperCase(),
      path: parsed.pathname || "/",
      time: new Date().toISOString(),
      result: "NOT INSPECTED"
    };
    historyItems.unshift(item);
    historyItems = historyItems.slice(0, 50);
    saveHistory();
    return item;
  }
  function resultMarkup(item) {
    return `<div class="result-card"><div class="result-title"><strong>Local URL parse completed</strong><span class="status-pill warning">NOT A SECURITY VERDICT</span></div><div class="result-grid"><span>Hostname</span><span>${escapeHtml(item.host)}</span><span>Protocol</span><span>${escapeHtml(item.protocol)}</span><span>Path</span><span>${escapeHtml(item.path)}</span><span>Query string</span><span>${item.queryPresent ? "Present (value hidden)" : "None"}</span><span>Inspection status</span><span>Not inspected by a remote engine</span></div><div class="result-warning"><strong>Important:</strong> This confirms only that the URL could be parsed. It does not establish that the destination is legitimate or safe. No DNS, HTTP, TLS, redirect, reputation or browser checks were performed.</div></div>`;
  }
  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, char => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[char]));
  }
  function runForm(input, output) {
    try {
      const parsed = parseLocalUrl(input.value);
      const item = inspect(parsed.href);
      item.queryPresent = Boolean(parsed.search);
      // Store only whether a query exists; query values may contain private tokens.
      historyItems[0].url = parsed.origin + parsed.pathname + (parsed.search ? "?[redacted]" : "") + parsed.hash;
      saveHistory();
      output.innerHTML = resultMarkup(item);
      showToast("Local URL parsing completed. No remote scan was run.");
    } catch (error) {
      output.innerHTML = `<div class="result-warning">${escapeHtml(error.message)}</div>`;
    }
  }
  function renderRecent() {
    const target = $("#recentList");
    if (!historyItems.length) { target.className = "empty-state"; target.textContent = "No inspections yet. Start by reviewing a URL above."; return; }
    target.className = "history-table";
    target.innerHTML = historyItems.slice(0,4).map(item => `<div class="provider-row"><span>${escapeHtml(item.host)}</span><span class="muted">${new Date(item.time).toLocaleString()}</span><b class="muted">Not inspected</b></div>`).join("");
  }
  function renderHistory() {
    const target = $("#historyList");
    if (!historyItems.length) { target.className = "empty-state"; target.textContent = "No local inspection history."; return; }
    target.className = "history-table";
    target.innerHTML = historyItems.map(item => `<div class="provider-row"><span><strong>${escapeHtml(item.host)}</strong><br><small class="muted">${escapeHtml(item.protocol)} · ${new Date(item.time).toLocaleString()}</small></span><b class="muted">Not inspected</b></div>`).join("");
  }
  function updateDashboard() { $("#metricTotal").textContent = String(historyItems.length); renderRecent(); }
  $("#quickForm").addEventListener("submit", event => { event.preventDefault(); $("#inspectUrl").value = $("#quickUrl").value; navigate("inspect"); runForm($("#inspectUrl"), $("#inspectionResult")); });
  $("#inspectForm").addEventListener("submit", event => { event.preventDefault(); runForm($("#inspectUrl"), $("#inspectionResult")); });
  $$("[data-page]").forEach(link => link.addEventListener("click", event => { event.preventDefault(); const page = link.dataset.page; history.replaceState(null, "", "#" + page); navigate(page); }));
  $$("[data-go]").forEach(button => button.addEventListener("click", () => { history.replaceState(null, "", "#" + button.dataset.go); navigate(button.dataset.go); }));
  window.addEventListener("hashchange", () => navigate(location.hash.slice(1)));
  $("#menuButton").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
  $("#themeButton").addEventListener("click", () => { document.body.classList.toggle("dark-theme"); localStorage.setItem("dli.preview.theme", document.body.classList.contains("dark-theme") ? "dark" : "light"); });
  $("#clearHistory").addEventListener("click", () => { historyItems = []; saveHistory(); renderHistory(); showToast("Local history cleared."); });
  $("#clearData").addEventListener("click", () => { historyItems = []; saveHistory(); showToast("Local inspection data deleted."); });
  try { if (localStorage.getItem("dli.preview.theme") === "dark") document.body.classList.add("dark-theme"); } catch {}
  updateDashboard();
  navigate(location.hash.slice(1) || "overview");
})();