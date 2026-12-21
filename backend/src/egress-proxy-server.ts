import { createEgressProxyServer } from "./security/egress-proxy";

function readPort(value: string | undefined): number {
  if (!value) return 3128;
  if (!/^\d{1,5}$/.test(value)) {
    throw new Error("EGRESS_PROXY_PORT must be an integer TCP port.");
  }
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error("EGRESS_PROXY_PORT must be between 1024 and 65535.");
  }
  return port;
}

const host = process.env.EGRESS_PROXY_HOST ?? "0.0.0.0";
const port = readPort(process.env.EGRESS_PROXY_PORT);
const server = createEgressProxyServer();

server.headersTimeout = 5_000;
server.requestTimeout = 10_000;
server.keepAliveTimeout = 1_000;
server.maxHeadersCount = 32;
server.maxConnections = 100;

server.listen(port, host, () => {
  process.stdout.write(`DLI egress proxy listening on ${host}:${port}\n`);
});

function shutdown(signal: string): void {
  process.stdout.write(`DLI egress proxy shutting down: ${signal}\n`);
  server.close((error) => {
    if (error) process.exitCode = 1;
    process.exit();
  });
  setTimeout(() => process.exit(1), 5_000).unref();
}

process.once("SIGTERM", () => shutdown("SIGTERM"));
process.once("SIGINT", () => shutdown("SIGINT"));
