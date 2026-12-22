import Fastify, { type FastifyInstance } from "fastify";
import { timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { isIP } from "node:net";
import ipaddr from "ipaddr.js";
import { createDatabasePool } from "./database/pool";
import { validateSubmittedUrl } from "./security/url-validation";
import { validateLiveNetworkTarget } from "./security/network-target-policy";
import { validatePublicFacebookUrl } from "./security/facebook-public-url";
import { scanUrlWithEngines } from "./security/multi-engine-analysis";

const SERVICE_NAME = "deep-link-intelligence";
const API_VERSION = "v1";
const VALIDATION_RATE_LIMIT = 30;
const VALIDATION_RATE_WINDOW_MS = 60_000;
const VALIDATION_RATE_MAX_KEYS = 5_000;

interface RateLimitBucket {
  count: number;
  resetAt: number;
}

export function buildApp(): FastifyInstance {
  // Each Fastify instance owns its pool; closing one app must not close another.
  const pool = createDatabasePool();
  const databaseConfigured = pool !== null;
  // Live egress remains opt-in until the API/worker network boundary is deployed.
  const scanWorkerUrl = process.env.DLI_SCAN_WORKER_URL?.trim().replace(/\/$/, "");
  const scanWorkerToken = process.env.DLI_SCAN_WORKER_TOKEN;
  let workerUrlValid = false;
  try {
    const parsedWorkerUrl = new URL(scanWorkerUrl || "");
    const workerHost = parsedWorkerUrl.hostname;
    const workerRange = isIP(workerHost) === 0 ? "unresolved" : ipaddr.process(workerHost).range();
    workerUrlValid = (parsedWorkerUrl.protocol === "http:" || parsedWorkerUrl.protocol === "https:") &&
      !parsedWorkerUrl.username && !parsedWorkerUrl.password && !parsedWorkerUrl.search && !parsedWorkerUrl.hash &&
      ["private", "loopback", "uniqueLocal"].includes(workerRange);
  } catch {
    workerUrlValid = false;
  }
  // Never run destination networking inside the public API process. Active
  // inspection is available only through the authenticated isolated worker.
  const liveScanningEnabled = process.env.DLI_LIVE_SCANNING_ENABLED === "true" &&
    workerUrlValid && typeof scanWorkerToken === "string" && scanWorkerToken.length >= 32;

  // Per-process abuse control. Production deployments with multiple API
  // replicas must additionally enforce a shared edge/gateway rate limit.
  const validationRateBuckets = new Map<string, RateLimitBucket>();
  const allowedOrigins = new Set(
    (process.env.DLI_ALLOWED_ORIGINS || "https://9r569.github.io")
      .split(",").map((origin) => origin.trim()).filter(Boolean)
  );
  let validationRequestCount = 0;
  const app = Fastify({
    logger: {
      level: process.env.LOG_LEVEL || "info",
      redact: {
        paths: [
          "req.headers.authorization",
          "req.headers.cookie",
          "req.headers['set-cookie']"
        ],
        censor: "[REDACTED]"
      }
    },
    ajv: { customOptions: { removeAdditional: false } },
    bodyLimit: 64 * 1024,
    requestTimeout: liveScanningEnabled ? 25_000 : 15_000,
    trustProxy: false
  });

  // Explicit origin allowlist for the static frontend. Never reflect arbitrary origins.
  app.addHook("onRequest", async (request, reply) => {
    const origin = request.headers.origin;
    if (origin && allowedOrigins.has(origin)) {
      reply
        .header("Access-Control-Allow-Origin", origin)
        .header("Vary", "Origin")
        .header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        .header("Access-Control-Allow-Headers", "Content-Type, X-DLI-Scan-Token")
        .header("Access-Control-Max-Age", "600");
    }
    if (request.method === "OPTIONS") {
      if (!origin || !allowedOrigins.has(origin)) {
        return reply.code(403).send({ error: "ORIGIN_NOT_ALLOWED" });
      }
      return reply.code(204).send();
    }
  });

  // This Fastify application owns its database pool lifecycle.
  app.addHook("onClose", async () => {
    await pool?.end();
  });

  app.addHook("onSend", async (_request, reply, payload) => {
    reply
      .header("X-Content-Type-Options", "nosniff")
      .header("X-Frame-Options", "DENY")
      .header("Referrer-Policy", "no-referrer")
      .header("Cache-Control", "no-store")
      .header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
      .header("Cross-Origin-Resource-Policy", "same-site");
    return payload;
  });

  // Serve the dashboard and its static assets from this same origin.
  // Fixed allowlist prevents user-controlled paths from reaching the filesystem.
  const frontendFiles: Record<string, { file: string; contentType: string }> = {
    "/": { file: "index.html", contentType: "text/html; charset=utf-8" },
    "/index.html": { file: "index.html", contentType: "text/html; charset=utf-8" },
    "/styles.css": { file: "styles.css", contentType: "text/css; charset=utf-8" },
    "/app.js": { file: "app.js", contentType: "application/javascript; charset=utf-8" },
    "/manifest.webmanifest": { file: "manifest.webmanifest", contentType: "application/manifest+json; charset=utf-8" },
    "/sw.js": { file: "sw.js", contentType: "application/javascript; charset=utf-8" },
    "/icons/dli-icon.svg": { file: "icons/dli-icon.svg", contentType: "image/svg+xml" }
  };

  app.get("/", async (_request, reply) => {
    const html = await readFile(join(process.cwd(), "public", "index.html"));
    return reply.type("text/html; charset=utf-8").send(html);
  });

  for (const [route, asset] of Object.entries(frontendFiles)) {
    if (route === "/") continue;
    app.get(route, async (_request, reply) => {
      const content = await readFile(join(process.cwd(), "public", asset.file));
      return reply.type(asset.contentType).send(content);
    });
  }

  // Liveness: confirms only that the API process can respond.
  app.get("/api/health", async () => ({
    status: "ok",
    service: SERVICE_NAME,
    apiVersion: API_VERSION,
    scanEngine: "CONFIGURED",
    analysisEngineSuite: "DLI_MULTI_ENGINE_V1",
    configuredAnalysisEngines: 10,
    scanMode: liveScanningEnabled ? "LIVE_NETWORK" : "STATIC_ONLY",
    database: databaseConfigured ? "CONFIGURED" : "NOT_CONFIGURED",
    remoteFetching: liveScanningEnabled,
    browserInspection: liveScanningEnabled ? "CONFIGURED" : "NOT_CONFIGURED"
  }));

  // Readiness: confirms required infrastructure is available.
  app.get("/api/ready", async (_request, reply) => {
    if (!databaseConfigured || !pool) {
      return reply.code(503).send({
        status: "not_ready",
        service: SERVICE_NAME,
        dependencies: { database: "NOT_CONFIGURED" }
      });
    }

    try {
      await pool.query("SELECT 1");
      return {
        status: "ready",
        service: SERVICE_NAME,
        dependencies: { database: "ok" }
      };
    } catch {
      return reply.code(503).send({
        status: "not_ready",
        service: SERVICE_NAME,
        dependencies: { database: "unavailable" }
      });
    }
  });

  // Live network scan is explicitly gated until deployment isolation is ready.
  app.post<{ Body: { url: string } }>("/api/v1/urls/scan", {
    onRequest: async (request, reply) => {
      const now = Date.now();
      const key = request.ip;
      let bucket = validationRateBuckets.get(key);
      if (!bucket || bucket.resetAt <= now) {
        if (validationRateBuckets.size >= VALIDATION_RATE_MAX_KEYS) {
          for (const [address, entry] of validationRateBuckets) {
            if (entry.resetAt <= now) validationRateBuckets.delete(address);
          }
        }
        if (!validationRateBuckets.has(key) &&
            validationRateBuckets.size >= VALIDATION_RATE_MAX_KEYS) {
          reply.header("Retry-After", "60");
          return reply.code(503).send({ error: "RATE_LIMIT_CAPACITY" });
        }
        bucket = { count: 0, resetAt: now + VALIDATION_RATE_WINDOW_MS };
        validationRateBuckets.set(key, bucket);
      }
      bucket.count += 1;
      validationRequestCount += 1;
      if (bucket.count > VALIDATION_RATE_LIMIT) {
        const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
        reply.header("Retry-After", String(retryAfter));
        return reply.code(429).send({ error: "RATE_LIMITED" });
      }
    },
    schema: {
      body: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: { url: { type: "string", minLength: 1, maxLength: 2048 } }
      }
    }
  }, async (request) => {
    const offlineResult = scanUrlWithEngines(request.body.url);
    if (!liveScanningEnabled || !scanWorkerUrl || !scanWorkerToken) return offlineResult;

    try {
      const workerResponse = await fetch(scanWorkerUrl + "/internal/v1/inspect", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer " + scanWorkerToken
        },
        body: JSON.stringify({ url: request.body.url }),
        signal: AbortSignal.timeout(22_000)
      });
      if (!workerResponse.ok) {
        return {
          ...offlineResult,
          browserInspection: {
            status: workerResponse.status === 429 ? "BUSY" : "FAILED",
            code: workerResponse.status === 429 ? "WORKER_BUSY" : "WORKER_UNAVAILABLE"
          }
        };
      }
      const browserInspection: unknown = await workerResponse.json();
      const browserStatus = typeof browserInspection === "object" && browserInspection !== null &&
        "status" in browserInspection && typeof browserInspection.status === "string"
        ? browserInspection.status
        : "FAILED";
      const browserCompleted = browserStatus === "COMPLETED";
      return {
        ...offlineResult,
        browserInspection,
        report: {
          ...offlineResult.report,
          coverage: {
            ...offlineResult.report.coverage,
            performed: browserCompleted
              ? [...offlineResult.report.coverage.performed, "Authenticated isolated browser worker — completed"]
              : offlineResult.report.coverage.performed,
            notPerformed: browserCompleted
              ? offlineResult.report.coverage.notPerformed.filter((item) =>
                  item !== "Isolated browser rendering and JavaScript inspection"
                )
              : offlineResult.report.coverage.notPerformed
          }
        }
      };
    } catch {
      return {
        ...offlineResult,
        browserInspection: {
          status: "FAILED",
          code: "WORKER_UNAVAILABLE"
        }
      };
    }
  });


  // Dispatch browser scans to an ephemeral GitHub-hosted runner. The GitHub
  // credential is server-only; the operator supplies a separate dashboard
  // access token per request, which is never persisted by the frontend.
  const scanDispatchBuckets = new Map<string, RateLimitBucket>();
  app.post<{ Body: { url: string } }>("/api/v1/browser-scans/dispatch", {
    onRequest: async (request, reply) => {
      const now = Date.now();
      const key = request.ip;
      let bucket = scanDispatchBuckets.get(key);
      if (!bucket || bucket.resetAt <= now) {
        if (scanDispatchBuckets.size >= VALIDATION_RATE_MAX_KEYS) {
          for (const [address, entry] of scanDispatchBuckets) {
            if (entry.resetAt <= now) scanDispatchBuckets.delete(address);
          }
        }
        if (!scanDispatchBuckets.has(key) && scanDispatchBuckets.size >= VALIDATION_RATE_MAX_KEYS) {
          reply.header("Retry-After", "60");
          return reply.code(503).send({ error: "RATE_LIMIT_CAPACITY" });
        }
        bucket = { count: 0, resetAt: now + VALIDATION_RATE_WINDOW_MS };
        scanDispatchBuckets.set(key, bucket);
      }
      bucket.count += 1;
      if (bucket.count > 3) {
        reply.header("Retry-After", String(Math.max(1, Math.ceil((bucket.resetAt - now) / 1000))));
        return reply.code(429).send({ error: "RATE_LIMITED" });
      }

      const expected = process.env.DLI_DASHBOARD_SCAN_TOKEN || "";
      const supplied = request.headers["x-dli-scan-token"];
      const suppliedToken = typeof supplied === "string" ? supplied : "";
      const expectedBytes = Buffer.from(expected);
      const suppliedBytes = Buffer.from(suppliedToken);
      const authorized = expectedBytes.length >= 32 &&
        suppliedBytes.length === expectedBytes.length &&
        timingSafeEqual(suppliedBytes, expectedBytes);
      if (!authorized) return reply.code(401).send({ error: "UNAUTHORIZED" });
    },
    schema: {
      body: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: { url: { type: "string", minLength: 1, maxLength: 2048 } }
      }
    }
  }, async (request, reply) => {
    const githubToken = process.env.DLI_GITHUB_ACTIONS_TOKEN || "";
    const allowedHosts = (process.env.DLI_SCAN_ALLOWED_HOSTS || "")
      .split(",").map((host) => host.trim().toLowerCase().replace(/\\.$/, "")).filter(Boolean);
    if (!githubToken || githubToken.length < 20 || allowedHosts.length === 0) {
      return reply.code(503).send({ error: "BROWSER_SCAN_DISPATCH_NOT_CONFIGURED" });
    }

    const target = validateLiveNetworkTarget(request.body.url);
    if (!target.ok) return reply.code(422).send({ error: target.code });
    const facebookPolicy = validatePublicFacebookUrl(target.url);
    if (!facebookPolicy.ok) return reply.code(422).send({ error: facebookPolicy.code });
    if (!allowedHosts.includes(target.hostname)) {
      return reply.code(403).send({ error: "TARGET_HOST_NOT_ALLOWLISTED" });
    }

    try {
      const githubResponse = await fetch(
        "https://api.github.com/repos/9r569/deep-link-intelligence/actions/workflows/manual-browser-scan.yml/dispatches",
        {
          method: "POST",
          headers: {
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + githubToken,
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json"
          },
          body: JSON.stringify({ ref: "main", inputs: { target_url: target.url.toString() } }),
          signal: AbortSignal.timeout(10_000)
        }
      );
      if (!githubResponse.ok) {
        request.log.error({ statusCode: githubResponse.status }, "GitHub Actions dispatch rejected");
        return reply.code(502).send({ error: "GITHUB_DISPATCH_FAILED" });
      }
      const dispatch = await githubResponse.json().catch(() => ({})) as {
        workflow_run_id?: number;
        html_url?: string;
      };
      return reply.code(202).send({
        status: "QUEUED",
        workflowRunId: dispatch.workflow_run_id ?? null,
        workflowUrl: dispatch.html_url || "https://github.com/9r569/deep-link-intelligence/actions/workflows/manual-browser-scan.yml",
        targetHostname: target.hostname
      });
    } catch {
      return reply.code(502).send({ error: "GITHUB_DISPATCH_UNAVAILABLE" });
    }
  });

  // Preliminary validation only: this route never resolves DNS or contacts
  // the supplied destination. A valid result is not a safety verdict.
  app.post<{ Body: { url: string } }>("/api/v1/urls/validate", {
    onRequest: async (request, reply) => {
      const now = Date.now();
      const key = request.ip; // trustProxy=false: ignore client-supplied X-Forwarded-For.
      let bucket = validationRateBuckets.get(key);

      if (!bucket || bucket.resetAt <= now) {
        if (validationRateBuckets.size >= VALIDATION_RATE_MAX_KEYS) {
          // Opportunistic bounded cleanup; never allow attacker-controlled
          // client identities to grow this map without limit.
          for (const [address, entry] of validationRateBuckets) {
            if (entry.resetAt <= now) validationRateBuckets.delete(address);
          }
        }

        if (!validationRateBuckets.has(key) &&
            validationRateBuckets.size >= VALIDATION_RATE_MAX_KEYS) {
          reply.header("Retry-After", "60");
          return reply.code(503).send({
            error: "RATE_LIMIT_CAPACITY",
            message: "Request capacity is temporarily unavailable."
          });
        }

        bucket = { count: 0, resetAt: now + VALIDATION_RATE_WINDOW_MS };
        validationRateBuckets.set(key, bucket);
      }

      bucket.count += 1;
      validationRequestCount += 1;

      if (validationRequestCount % 100 === 0) {
        for (const [address, entry] of validationRateBuckets) {
          if (entry.resetAt <= now) validationRateBuckets.delete(address);
        }
      }

      if (bucket.count > VALIDATION_RATE_LIMIT) {
        const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
        reply.header("Retry-After", String(retryAfter));
        return reply.code(429).send({
          error: "RATE_LIMITED",
          message: "Too many URL validation requests. Try again later."
        });
      }
    },
    schema: {
      body: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: {
          url: { type: "string", minLength: 1, maxLength: 2048 }
        }
      }
    }
  }, async (request, reply) => {
    const result = validateSubmittedUrl(request.body.url);
    if (!result.ok) {
      return reply.code(422).send({
        valid: false,
        error: result.code,
        inspection: "NOT_INSPECTED"
      });
    }

    return {
      valid: true,
      inspection: "NOT_INSPECTED",
      destination: {
        scheme: result.scheme,
        hostname: result.hostname,
        port: result.port,
        redactedUrl: result.redactedUrl,
        hasQuery: result.hasQuery,
        hasFragment: result.hasFragment,
        hostIsIpLiteral: result.hostIsIpLiteral
      }
    };
  });

  app.setNotFoundHandler(async (_request, reply) => {
    return reply.code(404).send({
      error: "NOT_FOUND",
      message: "The requested API route does not exist."
    });
  });

  app.setErrorHandler((error: unknown, request, reply) => {
    const candidateStatus = (
      typeof error === "object" &&
      error !== null &&
      "statusCode" in error &&
      typeof error.statusCode === "number"
    ) ? error.statusCode : 500;

    const statusCode = candidateStatus >= 400 && candidateStatus < 500
      ? candidateStatus
      : 500;

    // Do not log raw parser/validator errors: their messages can contain
    // fragments of attacker-controlled request data.
    const errorName = error instanceof Error ? error.name : "UnknownError";
    const errorCode = (
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      typeof error.code === "string"
    ) ? error.code : "UNCLASSIFIED";
    request.log.error(
      { errorName, errorCode, statusCode },
      "Request failed"
    );

    const clientErrors: Record<number, { error: string; message: string }> = {
      400: { error: "BAD_REQUEST", message: "The request is invalid." },
      413: { error: "PAYLOAD_TOO_LARGE", message: "The request body is too large." },
      415: { error: "UNSUPPORTED_MEDIA_TYPE", message: "The request content type is not supported." }
    };
    const safeClientError = clientErrors[statusCode] ?? {
      error: "CLIENT_ERROR",
      message: "The request could not be accepted."
    };

    return reply.code(statusCode).send(
      statusCode === 500
        ? {
            error: "INTERNAL_SERVER_ERROR",
            message: "The server could not complete the request."
          }
        : safeClientError
    );
  });

  return app;
}
