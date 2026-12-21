import { buildApp } from "./app";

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
    try {
      // A failed listen must release any resources initialized by plugins
      // or the application lifecycle before the process terminates.
      await app.close();
    } catch (closeError) {
      app.log.error(closeError, "API cleanup after startup failure failed");
    }
  }
}

let shutdownStarted = false;

async function shutdown(signal: string): Promise<void> {
  if (shutdownStarted) return;
  shutdownStarted = true;
  app.log.info({ signal }, "Shutting down API server");
  try {
    // app.close() runs the onClose hook, which closes the database pool.
    // Let Node exit naturally so pending logs and close callbacks can finish.
    await app.close();
  } catch (error) {
    app.log.error(error, "Graceful shutdown failed");
    process.exitCode = 1;
  }
}

process.once("SIGINT", () => void shutdown("SIGINT"));
process.once("SIGTERM", () => void shutdown("SIGTERM"));

void start();
