const test = require("node:test");
const assert = require("node:assert/strict");
const { buildApp } = require("../backend/dist/app");

const originalFetch = global.fetch;
const envKeys = [
  "DLI_DASHBOARD_SCAN_TOKEN",
  "DLI_GITHUB_ACTIONS_TOKEN",
  "DLI_SCAN_ALLOWED_HOSTS"
];
const previousEnv = Object.fromEntries(envKeys.map(key => [key, process.env[key]]));

test("cloud browser dispatch is protected, allowlisted and server-side", async (t) => {
  process.env.DLI_DASHBOARD_SCAN_TOKEN = "dashboard-test-token-".padEnd(40, "x");
  process.env.DLI_GITHUB_ACTIONS_TOKEN = "github-actions-test-token";
  process.env.DLI_SCAN_ALLOWED_HOSTS = "approved.example, www.approved.example";

  let dispatchCalls = 0;
  global.fetch = async (url, options) => {
    dispatchCalls += 1;
    assert.equal(url, "https://api.github.com/repos/9r569/deep-link-intelligence/actions/workflows/manual-browser-scan.yml/dispatches");
    assert.equal(options.method, "POST");
    assert.equal(options.headers.Authorization, "Bearer github-actions-test-token");
    assert.deepEqual(JSON.parse(options.body), {
      ref: "main",
      inputs: { target_url: "https://approved.example/path" }
    });
    return new Response(JSON.stringify({
      workflow_run_id: 987654,
      html_url: "https://github.com/9r569/deep-link-intelligence/actions/runs/987654"
    }), { status: 200, headers: { "content-type": "application/json" } });
  };

  const app = buildApp();
  t.after(async () => {
    await app.close();
    global.fetch = originalFetch;
    for (const key of envKeys) {
      if (previousEnv[key] === undefined) delete process.env[key];
      else process.env[key] = previousEnv[key];
    }
  });

  await t.test("rejects missing dashboard token", async () => {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/browser-scans/dispatch",
      payload: { url: "https://approved.example/path" }
    });
    assert.equal(response.statusCode, 401);
    assert.equal(dispatchCalls, 0);
  });

  await t.test("rejects hosts outside the exact allowlist", async () => {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/browser-scans/dispatch",
      headers: { "x-dli-scan-token": process.env.DLI_DASHBOARD_SCAN_TOKEN },
      payload: { url: "https://not-approved.example/" }
    });
    assert.equal(response.statusCode, 403);
    assert.equal(response.json().error, "TARGET_HOST_NOT_ALLOWLISTED");
    assert.equal(dispatchCalls, 0);
  });

  await t.test("dispatches an approved HTTPS target without exposing GitHub credentials", async () => {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/browser-scans/dispatch",
      headers: { "x-dli-scan-token": process.env.DLI_DASHBOARD_SCAN_TOKEN },
      payload: { url: "https://approved.example/path" }
    });
    assert.equal(response.statusCode, 202);
    assert.deepEqual(response.json(), {
      status: "QUEUED",
      workflowRunId: 987654,
      workflowUrl: "https://github.com/9r569/deep-link-intelligence/actions/runs/987654",
      targetHostname: "approved.example"
    });
    assert.equal(dispatchCalls, 1);
  });
});
