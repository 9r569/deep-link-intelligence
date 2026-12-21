import { domainToASCII } from "node:url";
import { isIP } from "node:net";
import { createServer as createHttpServer, type Server } from "node:http";
import { connect as netConnect, type Socket } from "node:net";
import type { Duplex } from "node:stream";
import { resolvePublicHost, type DnsResolver, type DnsValidationResult, type ResolvedAddress } from "./dns-validation";

export interface ConnectTarget {
  hostname: string;
  port: 443;
  isIpLiteral: boolean;
}

export type ConnectTargetResult =
  | { ok: true; target: ConnectTarget }
  | { ok: false; code: "invalid_connect_authority" | "unsupported_connect_port" };

export type PinnedConnector = (
  address: ResolvedAddress,
  port: number,
  timeoutMs: number
) => Promise<Socket>;

export interface EgressProxyOptions {
  resolver?: DnsResolver;
  connector?: PinnedConnector;
  connectTimeoutMs?: number;
  dnsTimeoutMs?: number;
  tunnelIdleTimeoutMs?: number;
  maxConcurrentConnects?: number;
  maxTunnelBytes?: number;
  maxActiveTunnelBytes?: number;
}

const DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
const DEFAULT_DNS_TIMEOUT_MS = 5_000;
const DEFAULT_TUNNEL_IDLE_TIMEOUT_MS = 60_000;
const DEFAULT_MAX_CONCURRENT_CONNECTS = 64;
const DEFAULT_MAX_TUNNEL_BYTES = 20 * 1024 * 1024;
const DEFAULT_MAX_ACTIVE_TUNNEL_BYTES = 64 * 1024 * 1024;
const MAX_AUTHORITY_LENGTH = 512;

export function parseConnectAuthority(authority: string): ConnectTargetResult {
  if (
    typeof authority !== "string" ||
    authority.length === 0 ||
    authority.length > MAX_AUTHORITY_LENGTH ||
    /[\s\\/@?#%,]/.test(authority)
  ) {
    return { ok: false, code: "invalid_connect_authority" };
  }

  let parsed: URL;
  try {
    parsed = new URL(`https://${authority}`);
  } catch {
    return { ok: false, code: "invalid_connect_authority" };
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.pathname !== "/" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    return { ok: false, code: "invalid_connect_authority" };
  }

  const port = parsed.port === "" ? 443 : Number(parsed.port);
  if (!Number.isInteger(port) || port !== 443) {
    return { ok: false, code: "unsupported_connect_port" };
  }

  let hostname = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const ipFamily = isIP(hostname);
  if (ipFamily === 0) {
    hostname = domainToASCII(hostname);
    if (
      !hostname ||
      hostname.length > 253 ||
      hostname.endsWith(".") ||
      hostname.split(".").some((label) =>
        label.length === 0 ||
        label.length > 63 ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
      )
    ) {
      return { ok: false, code: "invalid_connect_authority" };
    }
  }

  return {
    ok: true,
    target: { hostname, port: 443, isIpLiteral: ipFamily !== 0 }
  };
}

const defaultPinnedConnector: PinnedConnector = (address, port, timeoutMs) =>
  new Promise((resolve, reject) => {
    const connection = netConnect({
      host: address.address,
      family: address.family,
      port
    });

    const timer = setTimeout(() => {
      connection.destroy();
      reject(new Error("Pinned connection timed out."));
    }, timeoutMs);

    const onError = (error: Error) => {
      clearTimeout(timer);
      reject(error);
    };

    connection.once("error", onError);
    connection.once("connect", () => {
      clearTimeout(timer);
      connection.removeListener("error", onError);
      resolve(connection);
    });
  });
function sendProxyError(client: Duplex, status: number, reason: string): void {
  if (client.destroyed) return;
  client.end(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

export function createEgressProxyServer(options: EgressProxyOptions = {}): Server {
  const resolver = options.resolver;
  const connector = options.connector ?? defaultPinnedConnector;
  const timeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const dnsTimeoutMs = options.dnsTimeoutMs ?? DEFAULT_DNS_TIMEOUT_MS;
  const tunnelIdleTimeoutMs = options.tunnelIdleTimeoutMs ?? DEFAULT_TUNNEL_IDLE_TIMEOUT_MS;
  const maxConcurrentConnects = options.maxConcurrentConnects ?? DEFAULT_MAX_CONCURRENT_CONNECTS;
  const maxTunnelBytes = options.maxTunnelBytes ?? DEFAULT_MAX_TUNNEL_BYTES;
  const maxActiveTunnelBytes = options.maxActiveTunnelBytes ?? DEFAULT_MAX_ACTIVE_TUNNEL_BYTES;

  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30_000) {
    throw new Error("connectTimeoutMs must be between 100 and 30000.");
  }
  if (!Number.isInteger(dnsTimeoutMs) || dnsTimeoutMs < 100 || dnsTimeoutMs > 15_000) {
    throw new Error("dnsTimeoutMs must be between 100 and 15000.");
  }
  if (!Number.isInteger(tunnelIdleTimeoutMs) || tunnelIdleTimeoutMs < 1_000 || tunnelIdleTimeoutMs > 300_000) {
    throw new Error("tunnelIdleTimeoutMs must be between 1000 and 300000.");
  }
  if (!Number.isInteger(maxConcurrentConnects) || maxConcurrentConnects < 1 || maxConcurrentConnects > 4096) {
    throw new Error("maxConcurrentConnects must be between 1 and 4096.");
  }
  if (!Number.isSafeInteger(maxTunnelBytes) || maxTunnelBytes < 1024 || maxTunnelBytes > 1024 * 1024 * 1024) {
    throw new Error("maxTunnelBytes must be between 1024 and 1073741824.");
  }
  if (!Number.isSafeInteger(maxActiveTunnelBytes) || maxActiveTunnelBytes < 1024 || maxActiveTunnelBytes > 4 * 1024 * 1024 * 1024) {
    throw new Error("maxActiveTunnelBytes must be between 1024 and 4294967296.");
  }

  let activeConnects = 0;
  let activeTunnelBytes = 0;
  const server = createHttpServer((request, response) => {
    response.writeHead(405, {
      "Connection": "close",
      "Content-Length": "0"
    });
    response.end();
  });

  server.on("connect", (request, client, head) => {
    if (activeConnects >= maxConcurrentConnects) {
      sendProxyError(client, 503, "Service Unavailable");
      return;
    }
    activeConnects += 1;
    let clientClosed = false;
    let processingComplete = false;
    let released = false;
    const dnsAbortController = new AbortController();
    const releaseSlotIfFinished = () => {
      if (released || !clientClosed || !processingComplete) return;
      released = true;
      activeConnects = Math.max(0, activeConnects - 1);
    };
    const abortPendingDns = () => {
      if (!processingComplete) dnsAbortController.abort();
    };
    client.once("close", () => {
      clientClosed = true;
      abortPendingDns();
      releaseSlotIfFinished();
    });
    // A peer may half-close or reset its socket before Node emits close.
    // Cancel DNS immediately while the CONNECT request is still being prepared.
    client.once("end", abortPendingDns);
    client.once("error", abortPendingDns);
    client.pause();

    void (async () => {
      const parsed = parseConnectAuthority(request.url ?? "");
      if (!parsed.ok) {
        sendProxyError(client, parsed.code === "unsupported_connect_port" ? 403 : 400,
          parsed.code === "unsupported_connect_port" ? "Forbidden" : "Bad Request");
        return;
      }

      let dnsTimer: ReturnType<typeof setTimeout> | undefined;
      let resolution: DnsValidationResult;
      try {
        resolution = await Promise.race([
          resolvePublicHost(parsed.target.hostname, resolver, dnsAbortController.signal),
          new Promise<never>((_, reject) => {
            dnsTimer = setTimeout(() => {
              dnsAbortController.abort();
              reject(new Error("DNS resolution timed out."));
            }, dnsTimeoutMs);
          })
        ]);
      } catch {
        sendProxyError(client, 502, "Bad Gateway");
        return;
      } finally {
        if (dnsTimer) clearTimeout(dnsTimer);
      }
      if (!resolution.ok) {
        sendProxyError(client, 403, "Forbidden");
        return;
      }
      if (client.destroyed) return;

      // One connection attempt per CONNECT request. A retry must start a new
      // request and repeat DNS validation rather than reuse stale answers.
      const selected = resolution.addresses[0];
      if (!selected) {
        sendProxyError(client, 502, "Bad Gateway");
        return;
      }

      let upstream: Socket;
      try {
        // The connector receives a literal validated address, never a hostname.
        upstream = await connector(selected, parsed.target.port, timeoutMs);
      } catch {
        sendProxyError(client, 502, "Bad Gateway");
        return;
      }

      if (client.destroyed) {
        upstream.destroy();
        return;
      }

      const clientSocket = client as Socket;
      const destroyTunnel = () => {
        client.destroy();
        upstream.destroy();
      };
      let tunnelBytes = head.length;
      let tunnelBudgetReleased = false;
      activeTunnelBytes += head.length;
      const releaseTunnelBudget = () => {
        if (tunnelBudgetReleased) return;
        tunnelBudgetReleased = true;
        activeTunnelBytes = Math.max(0, activeTunnelBytes - tunnelBytes);
      };
      client.once("close", releaseTunnelBudget);
      upstream.once("close", releaseTunnelBudget);
      const accountTunnelBytes = (chunk: Buffer | string) => {
        const chunkBytes = Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(chunk);
        tunnelBytes += chunkBytes;
        activeTunnelBytes += chunkBytes;
        if (tunnelBytes > maxTunnelBytes || activeTunnelBytes > maxActiveTunnelBytes) destroyTunnel();
      };
      if (tunnelBytes > maxTunnelBytes || activeTunnelBytes > maxActiveTunnelBytes) {
        destroyTunnel();
        return;
      }
      client.on("data", accountTunnelBytes);
      upstream.on("data", accountTunnelBytes);
      clientSocket.setTimeout(tunnelIdleTimeoutMs, destroyTunnel);
      // Production connectors return net.Socket instances. Guard the method
      // so lightweight injected test doubles remain usable.
      if (typeof upstream.setTimeout === "function") {
        upstream.setTimeout(tunnelIdleTimeoutMs, destroyTunnel);
      }

      client.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: DLI-Egress\r\n\r\n");
      if (head.length > 0) upstream.write(head);

      upstream.on("error", () => client.destroy());
      client.on("error", () => upstream.destroy());
      client.on("close", () => upstream.destroy());
      upstream.on("close", () => client.destroy());

      client.resume();
      client.pipe(upstream);
      upstream.pipe(client);
    })()
      .catch(() => sendProxyError(client, 502, "Bad Gateway"))
      .finally(() => {
        processingComplete = true;
        releaseSlotIfFinished();
      });
  });

  return server;
}
