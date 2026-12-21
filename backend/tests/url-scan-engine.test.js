"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { scanUrl } = require("../dist/security/url-scan-engine");

test("static scan reports a low-risk baseline without claiming safety", () => {
  const result = scanUrl("https://example.com/");
  assert.equal(result.engine, "DLI_STATIC_HEURISTIC_V2");
  assert.equal(result.mode, "STATIC_ONLY");
  assert.equal(result.verdict, "LOW_RISK");
  assert.equal(result.checks.dns, "NOT_PERFORMED");
  assert.equal(result.checks.reputation, "NOT_CONFIGURED");
  assert.ok(result.findings.some((item) => item.code === "NO_STATIC_INDICATORS"));
});

test("static scan detects HTTP and credential-themed hostname indicators", () => {
  const result = scanUrl("http://secure-login.example.com/account");
  assert.equal(result.verdict, "HIGH_RISK");
  assert.ok(result.findings.some((item) => item.code === "HTTP_NOT_ENCRYPTED"));
  assert.ok(result.findings.some((item) => item.code === "CREDENTIAL_THEMED_HOST"));
  assert.ok(result.findings.some((item) => item.code === "SENSITIVE_ACTION_PATH"));
});

test("static scan rejects private IP literals and never inspects them", () => {
  const result = scanUrl("http://127.0.0.1/");
  assert.equal(result.verdict, "INVALID");
  assert.equal(result.checks.syntax, "FAILED");
  assert.equal(result.destination.hostname, "");
});

test("static scan never returns query values or URL path contents", () => {
  const result = scanUrl("https://example.com/reset?token=secret-value");
  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes("secret-value"), false);
  assert.equal(serialized.includes("/reset"), false);
});

test("scan API exposes static scan results and reports its limited mode", async () => {
  const { buildApp } = require("../dist/app");
  const app = buildApp();
  try {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/urls/scan",
      payload: { url: "https://example.com/" }
    });
    assert.equal(response.statusCode, 200);
    const body = response.json();
    assert.equal(body.engine, "DLI_STATIC_HEURISTIC_V2");
    assert.equal(body.mode, "STATIC_ONLY");
    assert.equal(body.checks.dns, "NOT_PERFORMED");
  } finally {
    await app.close();
  }
});
