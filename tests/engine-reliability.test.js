"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { scanUrlWithEngines, executeDetectorSafely } = require("../backend/dist/security/multi-engine-analysis");

const benignCorpus = [
  "https://example.com/",
  "https://www.paypal.com/",
  "https://www.microsoft.com/",
  "https://accounts.google.com/",
  "https://www.apple.com/",
  "https://www.amazon.com/",
  "https://www.netflix.com/",
  "https://www.instagram.com/",
  "https://web.whatsapp.com/",
  "https://telegram.org/"
];

const suspiciousCorpus = [
  ["https://paypal.com.attacker.net/login", "BRAND_DOMAIN_SUFFIX_MISMATCH"],
  ["https://paypa1.com/", "DOMAIN_TYPOSQUATTING_SIMILARITY"],
  ["https://example.com/urgent-account-suspended", "PHISHING_LURE_LANGUAGE"],
  ["https://example.com/callback?state=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456", "POSSIBLE_SECRET_IN_URL"],
  ["https://example.com/download/setup.apk", "EXECUTABLE_DOWNLOAD_PATH"],
  ["https://example.com/open?target=mybank%3A%2F%2Ftransfer", "EMBEDDED_CUSTOM_APP_SCHEME"],
  ["https://example.com/?next=https%3A%2F%2Fevil.example%2F", "EXTERNAL_REDIRECT_PARAMETER"],
  ["https://example.com/%252f%252e%252e/", "DOUBLE_ENCODED_URL_DELIMITER"],
  ["https://example.com/submit?password=not-for-logs", "CREDENTIAL_PARAMETER_NAMES"]
];

test("benign baseline corpus does not trigger brand impersonation or high-risk verdicts", () => {
  for (const url of benignCorpus) {
    const result = scanUrlWithEngines(url);
    assert.equal(result.verdict, "LOW_RISK", url);
    assert.equal(result.findings.some(item => item.code === "BRAND_NAME_IN_HOST"), false, url);
    assert.equal(result.findings.some(item => item.code === "BRAND_DOMAIN_SUFFIX_MISMATCH"), false, url);
  }
});

test("adversarial regression corpus triggers its expected detector", () => {
  for (const [url, expectedCode] of suspiciousCorpus) {
    const result = scanUrlWithEngines(url);
    assert.ok(result.findings.some(item => item.code === expectedCode), url + " should trigger " + expectedCode);
  }
});

test("a throwing detector is isolated and its error message is never exposed", () => {
  const secret = "detector-internal-secret";
  const outcome = executeDetectorSafely({
    id: "broken-test-engine",
    name: "Broken test engine",
    version: "0.0.0",
    run() { throw new Error(secret); }
  }, "https://example.com/", "example.com");
  assert.equal(outcome.status, "FAILED");
  assert.deepEqual(outcome.findings, []);
  assert.equal(JSON.stringify(outcome).includes(secret), false);
});

test("a detector returning a malformed result is isolated as a failure", () => {
  const outcome = executeDetectorSafely({
    id: "malformed-test-engine",
    name: "Malformed test engine",
    version: "0.0.0",
    run() { return null; }
  }, "https://example.com/", "example.com");
  assert.equal(outcome.status, "FAILED");
  assert.deepEqual(outcome.findings, []);
});

test("all ten engines complete independently on a valid baseline URL", () => {
  const result = scanUrlWithEngines("https://example.com/");
  assert.equal(result.analysisEngines.length, 10);
  assert.equal(result.report.summary.completedEngines, 10);
  assert.equal(result.report.summary.skippedEngines, 0);
  assert.equal(result.report.summary.failedEngines, 0);
  assert.equal(result.report.failedEngines.length, 0);
  assert.ok(result.analysisEngines.every(engine => engine.status === "COMPLETED"));
});

test("invalid input is rejected and all engines are marked skipped, not failed", () => {
  const result = scanUrlWithEngines("javascript:alert(1)");
  assert.equal(result.verdict, "INVALID");
  assert.equal(result.riskScore, null);
  assert.equal(result.report.summary.skippedEngines, 10);
  assert.equal(result.report.summary.failedEngines, 0);
  assert.ok(result.analysisEngines.every(engine => engine.status === "SKIPPED_INVALID"));
});

test("engine findings are unique and sensitive query values never appear in reports", () => {
  const secret = "credential-value-never-log";
  const result = scanUrlWithEngines("https://example.com/login?password=" + secret);
  assert.equal(new Set(result.findings.map(item => item.code)).size, result.findings.length);
  assert.equal(JSON.stringify(result).includes(secret), false);
  assert.equal(JSON.stringify(result).includes("/login"), false);
});

test("offline engine suite handles a repeatable batch within a generous regression budget", () => {
  const started = process.hrtime.bigint();
  for (let index = 0; index < 250; index += 1) {
    const result = scanUrlWithEngines(benignCorpus[index % benignCorpus.length]);
    assert.equal(result.analysisEngines.length, 10);
  }
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
  assert.ok(elapsedMs < 5000, "250 offline scans took " + elapsedMs.toFixed(1) + "ms");
});
