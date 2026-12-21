const test = require("node:test");
const assert = require("node:assert/strict");
const { buildApp } = require("../backend/dist/app");

test("health endpoint reports process liveness without claiming scanner readiness", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({ method: "GET", url: "/api/health" });
    assert.equal(response.statusCode, 200);
    const body = response.json();
    assert.equal(body.status, "ok");
    assert.equal(body.scanEngine, "CONFIGURED");
    assert.equal(body.scanMode, "STATIC_ONLY");
    assert.equal(body.remoteFetching, false);
    assert.ok(["CONFIGURED", "NOT_CONFIGURED"].includes(body.database));
  } finally {
    await app.close();
  }
});

test("readiness endpoint refuses readiness when database is not configured", async () => {
  if (process.env.DATABASE_URL) {
    return;
  }
  const app = buildApp();
  try {
    const response = await app.inject({ method: "GET", url: "/api/ready" });
    assert.equal(response.statusCode, 503);
    assert.deepEqual(response.json(), {
      status: "not_ready",
      service: "deep-link-intelligence",
      dependencies: { database: "NOT_CONFIGURED" }
    });
  } finally {
    await app.close();
  }
});

test("unknown API route returns a stable not-found response", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({ method: "GET", url: "/api/does-not-exist" });
    assert.equal(response.statusCode, 404);
    assert.equal(response.json().error, "NOT_FOUND");
  } finally {
    await app.close();
  }
});

test("API responses include baseline hardening headers", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({ method: "GET", url: "/api/health" });
    assert.equal(response.headers["x-content-type-options"], "nosniff");
    assert.equal(response.headers["x-frame-options"], "DENY");
    assert.equal(response.headers["referrer-policy"], "no-referrer");
    assert.equal(response.headers["cache-control"], "no-store");
    assert.match(response.headers["content-security-policy"], /default-src 'self'/);
  } finally {
    await app.close();
  }
});
