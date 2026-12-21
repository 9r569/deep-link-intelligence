const test = require("node:test");
const assert = require("node:assert/strict");
const { buildApp } = require("../backend/dist/app");

test("scan API returns multi-engine results while remaining offline-only", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/urls/scan",
      payload: { url: "https://paypal.com.attacker.example/login" }
    });
    assert.equal(response.statusCode, 200);
    const body = response.json();
    assert.equal(body.engineSuite, "DLI_MULTI_ENGINE_V1");
    assert.equal(body.analysisEngines.length, 5);
    assert.equal(body.mode, "STATIC_ONLY");
    assert.equal(body.checks.dns, "NOT_PERFORMED");
    assert.equal(body.checks.http, "NOT_PERFORMED");
    assert.ok(body.findings.some(item => item.code === "BRAND_DOMAIN_SUFFIX_MISMATCH"));
  } finally {
    await app.close();
  }
});
