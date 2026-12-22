"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
const css = fs.readFileSync(path.join(root, "styles.css"), "utf8");
const js = fs.readFileSync(path.join(root, "app.js"), "utf8");

test("all six workspace pages exist and have matching navigation targets", () => {
  const pages = ["overview", "inspect", "history", "intelligence", "settings", "help"];
  for (const page of pages) {
    assert.match(html, new RegExp('id="page-' + page + '"'));
    assert.match(html, new RegExp('data-page="' + page + '"'));
  }
  for (const match of html.matchAll(/data-go="([^"]+)"/g)) {
    assert.ok(pages.includes(match[1]), "unknown data-go route: " + match[1]);
  }
});

test("all app.js static ID selectors resolve to an HTML element", () => {
  const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]));
  for (const match of js.matchAll(/\$\("#([A-Za-z][\w-]*)"/g)) {
    assert.ok(ids.has(match[1]), "missing HTML id #" + match[1]);
  }
});

test("navigation supports browser back and forward without replacing history", () => {
  assert.match(js, /history\.pushState\(/);
  assert.match(js, /addEventListener\("popstate"/);
  assert.doesNotMatch(js, /history\.replaceState\(/);
});

test("mobile drawer has a real overlay and keyboard dismissal", () => {
  assert.match(html, /id="sidebarOverlay"/);
  assert.match(js, /overlay\.addEventListener\("click"/);
  assert.match(js, /event\.key === "Escape"/);
  assert.match(js, /aria-expanded/);
  assert.match(css, /\.sidebar-overlay\.visible/);
});

test("frontend submits URLs to the static scan API and never fetches the destination", () => {
  assert.match(js, /new URL\(String\(raw\)\.trim\(\)\)/);
  assert.match(js, /fetch\(API_BASE_URL \+ "\/api\/v1\/urls\/scan"/);
  assert.doesNotMatch(js, /fetch\(\s*(?:raw|input\.value|parsed)/);
  assert.doesNotMatch(js, /XMLHttpRequest|window\.open\s*\(/);
});

test("sticky header and mobile responsive rules are present", () => {
  assert.match(css, /\.topbar\s*\{[^}]*position:\s*sticky/s);
  assert.match(css, /@media\s*\(max-width:\s*720px\)/);
});

test("scan results distinguish offline URL scoring from isolated browser inspection", () => {
  assert.match(js, /scan\.browserInspection/);
  assert.match(js, /browser-inspection-card/);
  assert.match(js, /browserSandbox/);
  assert.match(js, /numeric risk score is calculated from URL-level indicators/);
  assert.match(js, /28_000/);
  assert.match(css, /\.browser-inspection-card/);
});


test("dashboard labels distinguish API availability, heuristic URL analysis and on-demand browser scans", () => {
  assert.match(html, /id="apiConnectionStatus"/);
  assert.match(html, /id="engineStatus"/);
  assert.match(html, /Multi-engine URL analysis/);
  assert.match(html, /Cloud browser scan/);
  assert.match(html, /separate, manually requested workflow/i);
  assert.match(js, /function updateApiStatus\(payload\)/);
  assert.doesNotMatch(js, /payload\.scanMode === "LIVE_NETWORK"/);
  assert.match(js, /workflowUrl \|\| "https:\/\/github\.com\/9r569\/deep-link-intelligence\/actions\/workflows\/manual-browser-scan\.yml"/);
});

test("history UI displays the actual saved scan status", () => {
  assert.match(js, /item\.status \|\| "Not inspected"/);
  assert.doesNotMatch(js, /<b class="muted">Static scan<\/b>/);
  assert.doesNotMatch(js, /<b class="muted">Not inspected<\/b>/);
});

test("history records real scan lifecycle states instead of an uninspected placeholder", () => {
  assert.match(js, /status: "SCAN RUNNING"/);
  assert.match(js, /item\.status = browserCompleted/);
  assert.match(js, /SCAN TIMED OUT/);
  assert.match(js, /SCAN FAILED/);
});

test("overview dashboard analytics are derived from actual saved scan records", () => {
  assert.match(html, /id="metricTotal"/);
  assert.match(html, /id="metricHighRisk"/);
  assert.match(html, /id="metricBrowser"/);
  assert.match(html, /id="metricFailed"/);
  assert.match(html, /id="activityChart"/);
  assert.match(html, /id="riskDistribution"/);
  assert.match(js, /function renderOverviewAnalytics/);
  assert.match(js, /item\.scanLevel = assessment\.level/);
  assert.match(js, /item\.browserStatus = payload\.browserInspection\?\.status/);
  assert.match(js, /item\.status = "SCAN RUNNING"/);
  assert.match(js, /No assessment data available yet/);
  assert.match(css, /\.dashboard-kpis/);
  assert.match(css, /\.dashboard-analytics/);
});
test("API connection indicators reflect the health endpoint without inventing scan mode", () => {
  assert.match(html, /id="sidebarEngineStatus"/);
  assert.match(js, /API health confirmed/);
  assert.doesNotMatch(js, /payload\.scanMode/);
});
