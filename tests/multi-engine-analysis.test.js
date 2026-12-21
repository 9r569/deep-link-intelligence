const test = require("node:test");
const assert = require("node:assert/strict");
const { scanUrlWithEngines } = require("../backend/dist/security/multi-engine-analysis");

test("multi-engine suite runs all offline engines for a valid URL", () => {
  const result = scanUrlWithEngines("https://example.com/");
  assert.equal(result.engine, "DLI_STATIC_HEURISTIC");
  assert.equal(result.engineSuite, "DLI_MULTI_ENGINE_V1");
  assert.equal(result.analysisEngines.length, 5);
  assert.ok(result.analysisEngines.every(engine => engine.status === "COMPLETED"));
  assert.equal(new Set(result.findings.map(item => item.code)).size, result.findings.length);
});

test("domain impersonation engine flags an official brand domain embedded before an unrelated suffix", () => {
  const result = scanUrlWithEngines("https://paypal.com.attacker.net/login");
  assert.ok(result.findings.some(item => item.code === "BRAND_DOMAIN_SUFFIX_MISMATCH"));
  assert.equal(result.riskScore, 40);
  assert.equal(result.analysisEngines[0].findingCount, 2);
  assert.equal(result.verdict, "HIGH_RISK");
});

test("credential intent engine detects parameter names without disclosing their values", () => {
  const result = scanUrlWithEngines("https://example.com/submit?email=person%40example.com&password=top-secret-value");
  assert.ok(result.findings.some(item => item.code === "CREDENTIAL_PARAMETER_NAMES"));
  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes("top-secret-value"), false);
  assert.equal(serialized.includes("person%40example.com"), false);
  assert.equal(result.destination.redactedUrl, "https://example.com/[path-redacted]");
});

test("redirect analysis engine detects an external redirect target without following it", () => {
  const result = scanUrlWithEngines("https://example.com/?next=https%3A%2F%2Fevil.example%2Flanding");
  assert.ok(result.findings.some(item => item.code === "EXTERNAL_REDIRECT_PARAMETER"));
  assert.equal(result.checks.redirects, "NOT_PERFORMED");
});

test("obfuscation engine detects double-encoded URL delimiters", () => {
  const result = scanUrlWithEngines("https://example.com/%252f%252e%252e/login");
  assert.ok(result.findings.some(item => item.code === "DOUBLE_ENCODED_URL_DELIMITER"));
});

test("invalid URLs skip every detector and remain rejected", () => {
  const result = scanUrlWithEngines("javascript:alert(1)");
  assert.equal(result.verdict, "INVALID");
  assert.ok(result.analysisEngines.every(engine => engine.status === "SKIPPED_INVALID"));
  assert.equal(result.analysisEngines.reduce((sum, engine) => sum + engine.findingCount, 0), 1);
});
