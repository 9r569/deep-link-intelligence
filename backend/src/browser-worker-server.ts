import Fastify, { type FastifyInstance } from "fastify";
import { timingSafeEqual } from "node:crypto";
import { inspectPageInBrowser, isBrowserProxyConfigured, type BrowserInspectionResult } from "./security/browser-inspection";

type Inspector = (url: unknown) => Promise<BrowserInspectionResult>;

function authorized(header: string | undefined, expected: string): boolean {
  if (!header?.startsWith("Bearer ")) return false;
  const supplied = Buffer.from(header.slice(7));
  const configured = Buffer.from(expected);
  return supplied.length === configured.length && timingSafeEqual(supplied, configured);
}

export function buildBrowserWorkerApp(
  inspector: Inspector = inspectPageInBrowser,
  configuredToken: string = process.env.DLI_SCAN_WORKER_TOKEN ?? ""
): FastifyInstance {
  let activeScan = false;
  const workerToken = configuredToken;
  const app = Fastify({ logger: false, bodyLimit: 4 * 1024, requestTimeout: 25_000, ajv: { customOptions: { removeAdditional: false } } });

  app.get("/health", async (_request, reply) => {
    const configured = Boolean(workerToken && workerToken.length >= 32 && isBrowserProxyConfigured());
    return reply.code(configured ? 200 : 503).send({
      status: configured ? "ready" : "not_ready",
      service: "dli-isolated-browser-worker",
      browser: "playwright",
      proxyConfigured: isBrowserProxyConfigured(),
      authenticationConfigured: Boolean(workerToken && workerToken.length >= 32),
      chromiumSandbox: process.env.DLI_CHROMIUM_SANDBOX !== "false",
      maxConcurrentScans: 1
    });
  });

  app.post<{ Body: { url: string } }>("/internal/v1/inspect", {
    onRequest: async (request, reply) => {
      if (!workerToken || workerToken.length < 32) return reply.code(503).send({ error: "WORKER_NOT_CONFIGURED" });
      if (!authorized(request.headers.authorization, workerToken)) return reply.code(401).send({ error: "UNAUTHORIZED" });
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
    if (activeScan) return reply.code(429).header("Retry-After", "5").send({ error: "WORKER_BUSY" });
    activeScan = true;
    try {
      return await inspector(request.body.url);
    } finally {
      activeScan = false;
    }
  });

  return app;
}

if (require.main === module) {
  const port = Number(process.env.DLI_SCAN_WORKER_PORT || 8080);
  const host = process.env.DLI_SCAN_WORKER_HOST || "0.0.0.0";
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error("DLI_SCAN_WORKER_PORT must be between 1024 and 65535.");
  }
  const token = process.env.DLI_SCAN_WORKER_TOKEN ?? "";
  // Keep the shared secret in the server closure, not in the environment
  // inherited by the Chromium child process.
  delete process.env.DLI_SCAN_WORKER_TOKEN;
  const app = buildBrowserWorkerApp(inspectPageInBrowser, token);
  void app.listen({ port, host }).then(() => {
    process.stdout.write("DLI isolated browser worker listening\\n");
  }).catch(() => {
    process.exitCode = 1;
  });
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.once(signal, () => {
      void app.close().finally(() => { process.exitCode = 0; });
    });
  }
}
