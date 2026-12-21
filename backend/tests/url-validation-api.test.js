"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { buildApp } = require("../dist/app");

test("URL validation endpoint returns minimized metadata without inspecting destination", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/urls/validate",
      payload: { url: "https://example.com/reset?token=do-not-return#secret" }
    });
    assert.equal(response.statusCode, 200);
    const body = response.json();
    assert.equal(body.valid, true);
    assert.equal(body.inspection, "NOT_INSPECTED");
    assert.equal(body.destination.hostname, "example.com");
    assert.equal(body.destination.redactedUrl, "https://example.com/[path-redacted]");
    assert.equal(JSON.stringify(body).includes("do-not-return"), false);
    assert.equal(JSON.stringify(body).includes("secret"), false);
  } finally {
    await app.close();
  }
});

test("URL validation endpoint rejects private addresses without network access", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/urls/validate",
      payload: { url: "http://169.254.169.254/latest/meta-data/" }
    });
    assert.equal(response.statusCode, 422);
    assert.deepEqual(response.json(), {
      valid: false,
      error: "non_public_ip",
      inspection: "NOT_INSPECTED"
    });
  } finally {
    await app.close();
  }
});

test("URL validation endpoint rejects unexpected request properties", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/urls/validate",
      payload: { url: "https://example.com", fetch: true }
    });
    assert.equal(response.statusCode, 400);
  } finally {
    await app.close();
  }
});


test("URL validation endpoint rate-limits repeated requests per client IP", async () => {
  const app = buildApp();
  try {
    for (let index = 0; index < 30; index += 1) {
      const response = await app.inject({
        method: "POST",
        url: "/api/v1/urls/validate",
        payload: { url: "https://example.com" }
      });
      assert.equal(response.statusCode, 200, `request ${index + 1} should be allowed`);
    }

    const limited = await app.inject({
      method: "POST",
      url: "/api/v1/urls/validate",
      payload: { url: "https://example.com" }
    });
    assert.equal(limited.statusCode, 429);
    assert.equal(limited.json().error, "RATE_LIMITED");
    assert.ok(Number(limited.headers["retry-after"]) >= 1);
  } finally {
    await app.close();
  }
});

test("URL validation rate limit does not trust spoofed forwarded IP headers", async () => {
  const app = buildApp();
  try {
    for (let index = 0; index < 30; index += 1) {
      const response = await app.inject({
        method: "POST",
        url: "/api/v1/urls/validate",
        headers: { "x-forwarded-for": `198.51.100.${index + 1}` },
        payload: { url: "https://example.com" }
      });
      assert.equal(response.statusCode, 200);
    }

    const limited = await app.inject({
      method: "POST",
      url: "/api/v1/urls/validate",
      headers: { "x-forwarded-for": "203.0.113.99" },
      payload: { url: "https://example.com" }
    });
    assert.equal(limited.statusCode, 429);
  } finally {
    await app.close();
  }
});
