const test = require("node:test");
const assert = require("node:assert/strict");
const { scanUrl } = require("../backend/dist/security/url-scan-engine.js");

test("recognizes the official Facebook domain without a brand impersonation penalty", () => {
  const result = scanUrl("https://www.facebook.com/");
  assert.equal(result.engine, "DLI_STATIC_HEURISTIC_V2");
  assert.equal(result.checks.brandDomain, "OFFICIAL_MATCH");
  assert.equal(result.findings.some((finding) => finding.code === "UNVERIFIED_BRAND_TERM_IN_HOST"), false);
  assert.equal(result.riskScore, 0);
  assert.equal(result.confidence, "LIMITED");
});

test("recognizes official brand subdomains", () => {
  const result = scanUrl("https://m.facebook.com/");
  assert.equal(result.checks.brandDomain, "OFFICIAL_MATCH");
  assert.equal(result.findings.some((finding) => finding.code === "UNVERIFIED_BRAND_TERM_IN_HOST"), false);
});

test("flags a brand term placed before an unrelated registered domain", () => {
  const result = scanUrl("https://facebook.com.evil-domain.org/");
  const finding = result.findings.find((item) => item.code === "UNVERIFIED_BRAND_TERM_IN_HOST");
  assert.ok(finding);
  assert.equal(finding.severity, "medium");
  assert.ok(finding.evidence.includes("hostname=facebook.com.evil-domain.org"));
  assert.equal(result.verdict, "SUSPICIOUS");
});

test("flags a brand term embedded in an unverified hostname", () => {
  const result = scanUrl("https://secure-facebook-login.org/");
  assert.equal(result.checks.brandDomain, "UNVERIFIED_BRAND_TERM");
  assert.ok(result.findings.some((finding) => finding.code === "UNVERIFIED_BRAND_TERM_IN_HOST"));
});

test("does not create a brand finding for an unrelated hostname", () => {
  const result = scanUrl("https://example.org/");
  assert.equal(result.checks.brandDomain, "NO_BRAND_TERM");
  assert.equal(result.findings.some((finding) => finding.code.includes("BRAND")), false);
});
