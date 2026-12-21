"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { buildApp } = require("../dist/app.js");

test("health endpoint reports the scanner is not configured", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({ method: "GET", url: "/api/health" });
    assert.equal(response.statusCode, 200);
    assert.equal(response.json().status, "ok");
    assert.equal(response.json().scanEngine, "NOT_CONFIGURED");
    assert.equal(response.json().database, "NOT_CONFIGURED");
    assert.equal(response.json().remoteFetching, false);
  } finally {
    await app.close();
  }
});

test("unknown API routes return a structured 404", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({ method: "GET", url: "/api/v1/unknown" });
    assert.equal(response.statusCode, 404);
    assert.equal(response.json().error, "NOT_FOUND");
  } finally {
    await app.close();
  }
});

test("API responses include baseline security headers", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({ method: "GET", url: "/api/health" });
    assert.equal(response.headers["x-content-type-options"], "nosniff");
    assert.equal(response.headers["x-frame-options"], "DENY");
    assert.equal(response.headers["cache-control"], "no-store");
    assert.match(response.headers["content-security-policy"], /default-src 'none'/);
  } finally {
    await app.close();
  }
});
