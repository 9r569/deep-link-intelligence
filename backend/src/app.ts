import Fastify, { type FastifyInstance } from "fastify";
import { databaseConfigured, pool } from "./database/pool";

const SERVICE_NAME = "deep-link-intelligence";
const API_VERSION = "v1";

export function buildApp(): FastifyInstance {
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
    bodyLimit: 64 * 1024,
    requestTimeout: 15_000,
    trustProxy: false,
    disableRequestLogging: false
  });

  app.addHook("onSend", async (_request, reply, payload) => {
    reply
      .header("X-Content-Type-Options", "nosniff")
      .header("X-Frame-Options", "DENY")
      .header("Referrer-Policy", "no-referrer")
      .header("Cache-Control", "no-store")
      .header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
      .header("Cross-Origin-Resource-Policy", "same-site");
    return payload;
  });

  // Liveness: confirms only that the API process can respond.
  app.get("/api/health", async () => ({
    status: "ok",
    service: SERVICE_NAME,
    apiVersion: API_VERSION,
    scanEngine: "NOT_CONFIGURED",
    database: databaseConfigured ? "CONFIGURED" : "NOT_CONFIGURED",
    remoteFetching: false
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

  app.setNotFoundHandler(async (_request, reply) => {
    return reply.code(404).send({
      error: "NOT_FOUND",
      message: "The requested API route does not exist."
    });
  });

  app.setErrorHandler((error: unknown, request, reply) => {
    request.log.error({ err: error }, "Request failed");

    const candidateStatus = (
      typeof error === "object" &&
      error !== null &&
      "statusCode" in error &&
      typeof error.statusCode === "number"
    ) ? error.statusCode : 500;

    const statusCode = candidateStatus >= 400 && candidateStatus < 500
      ? candidateStatus
      : 500;
    const safeClientMessage = error instanceof Error
      ? error.message
      : "The request could not be processed.";

    return reply.code(statusCode).send({
      error: statusCode === 500 ? "INTERNAL_SERVER_ERROR" : "BAD_REQUEST",
      message: statusCode === 500
        ? "The server could not complete the request."
        : safeClientMessage
    });
  });

  return app;
}
