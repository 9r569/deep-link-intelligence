import { createEgressProxyServer } from "./security/egress-proxy";

function readBoundedInteger(name: string, value: string | undefined, fallback: number, min: number, max: number): number {
  if (value === undefined || value === "") return fallback;
  if (!/^\d+$/.test(value)) throw new Error(`${name} must be an integer.`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be between ${min} and ${max}.`);
  }
  return parsed;
}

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
const server = createEgressProxyServer({
  connectTimeoutMs: readBoundedInteger("EGRESS_PROXY_CONNECT_TIMEOUT_MS", process.env.EGRESS_PROXY_CONNECT_TIMEOUT_MS, 5_000, 100, 30_000),
  dnsTimeoutMs: readBoundedInteger("EGRESS_PROXY_DNS_TIMEOUT_MS", process.env.EGRESS_PROXY_DNS_TIMEOUT_MS, 5_000, 100, 15_000),
  tunnelIdleTimeoutMs: readBoundedInteger("EGRESS_PROXY_TUNNEL_IDLE_TIMEOUT_MS", process.env.EGRESS_PROXY_TUNNEL_IDLE_TIMEOUT_MS, 60_000, 1_000, 300_000),
  maxConcurrentConnects: readBoundedInteger("EGRESS_PROXY_MAX_CONCURRENT_CONNECTS", process.env.EGRESS_PROXY_MAX_CONCURRENT_CONNECTS, 64, 1, 4_096),
  maxTunnelBytes: readBoundedInteger("EGRESS_PROXY_MAX_TUNNEL_BYTES", process.env.EGRESS_PROXY_MAX_TUNNEL_BYTES, 20 * 1024 * 1024, 1_024, 1024 * 1024 * 1024),
  maxActiveTunnelBytes: readBoundedInteger("EGRESS_PROXY_MAX_ACTIVE_TUNNEL_BYTES", process.env.EGRESS_PROXY_MAX_ACTIVE_TUNNEL_BYTES, 64 * 1024 * 1024, 1_024, 4 * 1024 * 1024 * 1024)
});

server.headersTimeout = 5_000;
server.requestTimeout = 10_000;
server.keepAliveTimeout = 1_000;
server.maxHeadersCount = 32;
server.maxConnections = 100;

// Track every accepted TCP socket, including upgraded CONNECT tunnels.
// Node's server.close() stops accepting new connections but does not reliably
// close upgraded sockets, so shutdown must explicitly destroy this set.
const activeSockets = new Set<import("node:net").Socket>();
server.on("connection", (socket) => {
  activeSockets.add(socket);
  socket.once("close", () => activeSockets.delete(socket));
});

server.listen(port, host, () => {
  process.stdout.write(`DLI egress proxy listening on ${host}:${port}\n`);
});

let shuttingDown = false;

function shutdown(signal: string): void {
  if (shuttingDown) return;
  shuttingDown = true;
  process.stdout.write(`DLI egress proxy shutting down: ${signal}\\n`);

  // Stop accepting first, then terminate active client/upstream sockets.
  // Closing the client side also aborts any DNS lookup still in progress.
  server.close((error) => {
    if (error) process.exitCode = 1;
  });
  for (const socket of activeSockets) socket.destroy();

  // A bounded fallback protects against an unexpected stuck handle.
  setTimeout(() => process.exit(1), 5_000).unref();
}

process.once("SIGTERM", () => shutdown("SIGTERM"));
process.once("SIGINT", () => shutdown("SIGINT"));
