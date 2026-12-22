"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { validateBrowserRequest } = require("../dist/security/browser-inspection");
const { buildBrowserWorkerApp } = require("../dist/browser-worker-server");

test("browser request policy permits only public HTTPS GET and HEAD requests", () => {
  assert.deepEqual(validateBrowserRequest("https://example.com/", "GET", 0), { allowed: true });
  assert.deepEqual(validateBrowserRequest("https://example.com/", "HEAD", 0), { allowed: true });
  assert.deepEqual(validateBrowserRequest("http://example.com/", "GET", 0), { allowed: false, code: "HTTPS_REQUIRED" });
  assert.deepEqual(validateBrowserRequest("https://example.com/", "POST", 0), { allowed: false, code: "HTTP_METHOD_BLOCKED" });
});

test("browser request policy blocks HTTPS downgrade redirects", () => {
  assert.deepEqual(
    validateBrowserRequest("http://example.com/login", "GET", 1, "https://example.com/"),
    { allowed: false, code: "HTTPS_DOWNGRADE_BLOCKED" }
  );
  assert.deepEqual(
    validateBrowserRequest("https://other.example/", "GET", 1, "https://example.com/"),
    { allowed: true }
  );
});

test("browser request policy rejects local, private and malformed destinations", () => {
  for (const url of [
    "https://127.0.0.1/",
    "https://169.254.169.254/",
    "https://localhost/",
    "https://user:password@example.com/",
    "https://example.com:8443/"
  ]) {
    assert.equal(validateBrowserRequest(url, "GET", 0).allowed, false, url);
  }
});

test("browser request policy enforces a maximum of five redirects", () => {
  assert.deepEqual(
    validateBrowserRequest("https://example.com/final", "GET", 6, "https://example.com/step"),
    { allowed: false, code: "REDIRECT_LIMIT_EXCEEDED" }
  );
});

test("browser worker rejects requests without its internal bearer token", async () => {
  const previousToken = process.env.DLI_SCAN_WORKER_TOKEN;
  process.env.DLI_SCAN_WORKER_TOKEN = "a".repeat(48);
  const app = buildBrowserWorkerApp(async () => ({ status: "COMPLETED" }));
  try {
    const response = await app.inject({
      method: "POST",
      url: "/internal/v1/inspect",
      payload: { url: "https://example.com/" }
    });
    assert.equal(response.statusCode, 401);
    assert.equal(response.json().error, "UNAUTHORIZED");
  } finally {
    await app.close();
    if (previousToken === undefined) delete process.env.DLI_SCAN_WORKER_TOKEN;
    else process.env.DLI_SCAN_WORKER_TOKEN = previousToken;
  }
});

test("browser worker accepts authenticated inspection jobs and does not expose credentials", async () => {
  const previousToken = process.env.DLI_SCAN_WORKER_TOKEN;
  process.env.DLI_SCAN_WORKER_TOKEN = "b".repeat(48);
  const app = buildBrowserWorkerApp(async (url) => ({
    status: "COMPLETED", inspectedHostname: new URL(url).hostname
  }));
  try {
    const response = await app.inject({
      method: "POST",
      url: "/internal/v1/inspect",
      headers: { authorization: "Bearer " + process.env.DLI_SCAN_WORKER_TOKEN },
      payload: { url: "https://example.com/" }
    });
    assert.equal(response.statusCode, 200);
    assert.equal(response.json().status, "COMPLETED");
    assert.equal(response.json().inspectedHostname, "example.com");
    assert.equal(response.body.includes(process.env.DLI_SCAN_WORKER_TOKEN), false);
  } finally {
    await app.close();
    if (previousToken === undefined) delete process.env.DLI_SCAN_WORKER_TOKEN;
    else process.env.DLI_SCAN_WORKER_TOKEN = previousToken;
  }
});

test("browser worker rejects additional request properties", async () => {
  const previousToken = process.env.DLI_SCAN_WORKER_TOKEN;
  process.env.DLI_SCAN_WORKER_TOKEN = "c".repeat(48);
  const app = buildBrowserWorkerApp(async () => ({ status: "COMPLETED" }));
  try {
    const response = await app.inject({
      method: "POST",
      url: "/internal/v1/inspect",
      headers: { authorization: "Bearer " + process.env.DLI_SCAN_WORKER_TOKEN },
      payload: { url: "https://example.com/", fetchPrivate: true }
    });
    assert.equal(response.statusCode, 400);
  } finally {
    await app.close();
    if (previousToken === undefined) delete process.env.DLI_SCAN_WORKER_TOKEN;
    else process.env.DLI_SCAN_WORKER_TOKEN = previousToken;
  }
});

test("browser worker permits only one concurrent scan", async () => {
  const previousToken = process.env.DLI_SCAN_WORKER_TOKEN;
  process.env.DLI_SCAN_WORKER_TOKEN = "d".repeat(48);
  let release;
  let markStarted;
  const started = new Promise((resolve) => { markStarted = resolve; });
  const app = buildBrowserWorkerApp(() => new Promise((resolve) => {
    release = () => resolve({ status: "COMPLETED" });
    markStarted();
  }));
  const headers = { authorization: "Bearer " + process.env.DLI_SCAN_WORKER_TOKEN };
  try {
    const first = app.inject({ method: "POST", url: "/internal/v1/inspect", headers, payload: { url: "https://example.com/" } });
    await started;
    const second = await app.inject({ method: "POST", url: "/internal/v1/inspect", headers, payload: { url: "https://example.org/" } });
    assert.equal(second.statusCode, 429);
    release();
    assert.equal((await first).statusCode, 200);
  } finally {
    await app.close();
    if (previousToken === undefined) delete process.env.DLI_SCAN_WORKER_TOKEN;
    else process.env.DLI_SCAN_WORKER_TOKEN = previousToken;
  }
});
