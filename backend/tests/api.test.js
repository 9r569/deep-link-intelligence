"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { buildApp } = require("../dist/app.js");

test("health endpoint reports static scanner configuration", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({ method: "GET", url: "/api/health" });
    assert.equal(response.statusCode, 200);
    assert.equal(response.json().status, "ok");
    assert.equal(response.json().scanEngine, "CONFIGURED");
    assert.equal(response.json().scanMode, "STATIC_ONLY");
    assert.equal(response.json().database, "NOT_CONFIGURED");
    assert.equal(response.json().remoteFetching, false);
    assert.equal(response.json().browserInspection, "NOT_CONFIGURED");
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
    assert.match(response.headers["content-security-policy"], /default-src 'self'/);
  } finally {
    await app.close();
  }
});

test("malformed JSON errors use a stable message without reflecting payload data", async () => {
  const app = buildApp();
  const marker = "private-request-marker";
  try {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/urls/validate",
      headers: { "content-type": "application/json" },
      payload: `{"url":"https://example.com","marker":"${marker}"`
    });
    assert.equal(response.statusCode, 400);
    assert.deepEqual(response.json(), {
      error: "BAD_REQUEST",
      message: "The request is invalid."
    });
    assert.equal(response.body.includes(marker), false);
  } finally {
    await app.close();
  }
});

test("oversized request bodies return a stable non-reflective error", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/urls/validate",
      headers: { "content-type": "application/json" },
      payload: "x".repeat(64 * 1024 + 1)
    });
    assert.equal(response.statusCode, 413);
    assert.deepEqual(response.json(), {
      error: "PAYLOAD_TOO_LARGE",
      message: "The request body is too large."
    });
  } finally {
    await app.close();
  }
});

test("unsupported request content types return a stable error", async () => {
  const app = buildApp();
  try {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/urls/validate",
      headers: { "content-type": "application/xml" },
      payload: "https://example.com"
    });
    assert.equal(response.statusCode, 415);
    assert.deepEqual(response.json(), {
      error: "UNSUPPORTED_MEDIA_TYPE",
      message: "The request content type is not supported."
    });
  } finally {
    await app.close();
  }
});

test("validation rate limit cannot be bypassed with spoofed forwarded IP headers", async () => {
  const app = buildApp();
  try {
    let lastResponse;
    for (let index = 0; index < 31; index += 1) {
      lastResponse = await app.inject({
        method: "POST",
        url: "/api/v1/urls/validate",
        headers: {
          "content-type": "application/json",
          "x-forwarded-for": `198.51.100.${index + 1}`
        },
        payload: { url: "https://example.com" }
      });
    }

    assert.equal(lastResponse.statusCode, 429);
    assert.equal(lastResponse.json().error, "RATE_LIMITED");
    assert.ok(Number(lastResponse.headers["retry-after"]) >= 1);
  } finally {
    await app.close();
  }
});


test("validation rate-limit identity storage is capped under many client addresses", async () => {
  const app = buildApp();
  try {
    let lastResponse;
    for (let index = 0; index < 5001; index += 1) {
      const secondOctet = 16 + Math.floor(index / 65536);
      const thirdOctet = Math.floor((index % 65536) / 256);
      const fourthOctet = index % 256;
      const remoteAddress = `172.${secondOctet}.${thirdOctet}.${fourthOctet}`;
      lastResponse = await app.inject({
        method: "POST",
        url: "/api/v1/urls/validate",
        remoteAddress,
        payload: { url: "https://example.com" }
      });
    }

    assert.equal(lastResponse.statusCode, 503);
    assert.equal(lastResponse.json().error, "RATE_LIMIT_CAPACITY");
    assert.equal(lastResponse.headers["retry-after"], "60");
  } finally {
    await app.close();
  }
});

test("readiness fails closed when PostgreSQL is not configured", async () => {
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

test("IPv6 client addresses receive independent rate-limit buckets", async () => {
  const app = buildApp();
  try {
    for (let index = 0; index < 31; index += 1) {
      await app.inject({
        method: "POST",
        url: "/api/v1/urls/validate",
        remoteAddress: "198.51.100.77",
        payload: { url: "https://example.com" }
      });
    }

    const ipv6Response = await app.inject({
      method: "POST",
      url: "/api/v1/urls/validate",
      remoteAddress: "2001:db8::77",
      payload: { url: "https://example.com" }
    });
    assert.equal(ipv6Response.statusCode, 200);
    assert.equal(ipv6Response.json().inspection, "NOT_INSPECTED");
  } finally {
    await app.close();
  }
});

test("unexpected internal errors never expose exception messages", async () => {
  const app = buildApp();
  const secretMarker = "internal-db-password-marker";
  app.get("/__test/internal-error", async () => {
    throw new Error(secretMarker);
  });

  try {
    const response = await app.inject({
      method: "GET",
      url: "/__test/internal-error"
    });
    assert.equal(response.statusCode, 500);
    assert.deepEqual(response.json(), {
      error: "INTERNAL_SERVER_ERROR",
      message: "The server could not complete the request."
    });
    assert.equal(response.body.includes(secretMarker), false);
  } finally {
    await app.close();
  }
});

test("active scanning remains disabled when only the legacy toggle is set", async () => {
  const previous = {
    enabled: process.env.DLI_LIVE_SCANNING_ENABLED,
    workerUrl: process.env.DLI_SCAN_WORKER_URL,
    token: process.env.DLI_SCAN_WORKER_TOKEN
  };
  process.env.DLI_LIVE_SCANNING_ENABLED = "true";
  delete process.env.DLI_SCAN_WORKER_URL;
  delete process.env.DLI_SCAN_WORKER_TOKEN;
  const app = buildApp();
  try {
    const health = await app.inject({ method: "GET", url: "/api/health" });
    assert.equal(health.json().scanMode, "STATIC_ONLY");
    assert.equal(health.json().remoteFetching, false);
    assert.equal(health.json().browserInspection, "NOT_CONFIGURED");
  } finally {
    await app.close();
    if (previous.enabled === undefined) delete process.env.DLI_LIVE_SCANNING_ENABLED; else process.env.DLI_LIVE_SCANNING_ENABLED = previous.enabled;
    if (previous.workerUrl === undefined) delete process.env.DLI_SCAN_WORKER_URL; else process.env.DLI_SCAN_WORKER_URL = previous.workerUrl;
    if (previous.token === undefined) delete process.env.DLI_SCAN_WORKER_TOKEN; else process.env.DLI_SCAN_WORKER_TOKEN = previous.token;
  }
});

test("API forwards active inspection only to a configured authenticated worker", async () => {
  const http = require("node:http");
  const previous = {
    enabled: process.env.DLI_LIVE_SCANNING_ENABLED,
    workerUrl: process.env.DLI_SCAN_WORKER_URL,
    token: process.env.DLI_SCAN_WORKER_TOKEN
  };
  const token = "phase-three-test-token-".padEnd(48, "x");
  const worker = http.createServer((request, response) => {
    let body = "";
    request.setEncoding("utf8");
    request.on("data", chunk => { body += chunk; });
    request.on("end", () => {
      assert.equal(request.url, "/internal/v1/inspect");
      assert.equal(request.headers.authorization, "Bearer " + token);
      assert.equal(JSON.parse(body).url, "https://example.com/");
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ status: "COMPLETED", engine: "DLI_ISOLATED_BROWSER_V1" }));
    });
  });
  await new Promise(resolve => worker.listen(0, "127.0.0.1", resolve));
  process.env.DLI_LIVE_SCANNING_ENABLED = "true";
  process.env.DLI_SCAN_WORKER_URL = "http://127.0.0.1:" + worker.address().port;
  process.env.DLI_SCAN_WORKER_TOKEN = token;
  const app = buildApp();
  try {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/urls/scan",
      payload: { url: "https://example.com/" }
    });
    assert.equal(response.statusCode, 200);
    assert.equal(response.json().browserInspection.status, "COMPLETED");
    assert.ok(response.json().report.coverage.performed.some(item => item.includes("isolated browser worker")));
  } finally {
    await app.close();
    await new Promise(resolve => worker.close(resolve));
    if (previous.enabled === undefined) delete process.env.DLI_LIVE_SCANNING_ENABLED; else process.env.DLI_LIVE_SCANNING_ENABLED = previous.enabled;
    if (previous.workerUrl === undefined) delete process.env.DLI_SCAN_WORKER_URL; else process.env.DLI_SCAN_WORKER_URL = previous.workerUrl;
    if (previous.token === undefined) delete process.env.DLI_SCAN_WORKER_TOKEN; else process.env.DLI_SCAN_WORKER_TOKEN = previous.token;
  }
});
