"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { scanUrlWithEngines } = require("../dist/security/multi-engine-analysis");

test("scan report contains an explainable score and explicit coverage", () => {
  const result = scanUrlWithEngines("https://example.com/");
  assert.equal(result.report.version, "DLI_SCAN_REPORT_V1");
  assert.equal(result.report.summary.riskLevel, "LOW");
  assert.equal(result.report.summary.riskScore, result.riskAssessment.score);
  assert.equal(result.report.summary.completedEngines, 10);
  assert.ok(result.report.coverage.performed.length >= 2);
  assert.ok(result.report.coverage.notPerformed.includes("DNS resolution"));
  assert.ok(result.report.coverage.notConfigured.includes("External domain/IP reputation feeds"));
  assert.match(result.report.summary.statement, /does not prove/i);
});

test("detailed report does not disclose URL paths or sensitive query values", () => {
  const result = scanUrlWithEngines("https://example.com/account/reset?token=top-secret-value");
  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes("top-secret-value"), false);
  assert.equal(serialized.includes("/account/reset"), false);
  assert.ok(result.report.findingEvidence.length > 0);
  assert.ok(result.report.findingEvidence.every((entry) => typeof entry.engineId === "string" && entry.engineId.length > 0));
});

test("invalid URL report is explicitly unscorable rather than zero-risk", () => {
  const result = scanUrlWithEngines("not-a-valid-url");
  assert.equal(result.report.summary.riskLevel, "UNSCORABLE");
  assert.equal(result.report.summary.riskScore, null);
  assert.equal(result.riskAssessment.score, null);
  assert.equal(result.riskScore, null);
  assert.equal(result.report.coverage.notPerformed[0], "Security analysis was skipped because URL validation failed.");
});
