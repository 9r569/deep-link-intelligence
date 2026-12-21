import { buildApp } from "./app";
import { pool } from "./database/pool";

const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || "0.0.0.0";

if (!Number.isInteger(port) || port < 1 || port > 65_535) {
  throw new Error("PORT must be an integer between 1 and 65535.");
}

const app = buildApp();

async function start(): Promise<void> {
  try {
    await app.listen({ port, host });
    app.log.info({ host, port }, "Deep Link Intelligence API started");
  } catch (error) {
    app.log.error(error, "Unable to start API server");
    process.exitCode = 1;
  }
}

async function shutdown(signal: string): Promise<void> {
  app.log.info({ signal }, "Shutting down API server");
  try {
    await app.close();
    await pool?.end();
    process.exit(0);
  } catch (error) {
    app.log.error(error, "Graceful shutdown failed");
    process.exit(1);
  }
}

process.once("SIGINT", () => void shutdown("SIGINT"));
process.once("SIGTERM", () => void shutdown("SIGTERM"));

void start();
