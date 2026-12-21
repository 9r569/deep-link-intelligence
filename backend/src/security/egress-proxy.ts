import { domainToASCII } from "node:url";
import { isIP } from "node:net";
import { createServer, type Server, type Socket } from "node:net";
import { resolvePublicHost, type DnsResolver, type ResolvedAddress } from "./dns-validation";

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
}

const DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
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
    const socket = createServer; // Keep net socket construction explicit below.
    void socket;
    const connection = new (requireNetSocket())({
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

// Kept as a function so tests can inject a connector and never open outbound sockets.
function requireNetSocket(): typeof import("node:net").Socket {
  return require("node:net").Socket;
}

function sendProxyError(client: Socket, status: number, reason: string): void {
  if (client.destroyed) return;
  client.end(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

export function createEgressProxyServer(options: EgressProxyOptions = {}): Server {
  const resolver = options.resolver;
  const connector = options.connector ?? defaultPinnedConnector;
  const timeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;

  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30_000) {
    throw new Error("connectTimeoutMs must be between 100 and 30000.");
  }

  const server = createServer((request, response) => {
    response.writeHead(405, {
      "Connection": "close",
      "Content-Length": "0"
    });
    response.end();
  });

  server.on("connect", (request, client, head) => {
    client.pause();

    void (async () => {
      const parsed = parseConnectAuthority(request.url ?? "");
      if (!parsed.ok) {
        sendProxyError(client, parsed.code === "unsupported_connect_port" ? 403 : 400,
          parsed.code === "unsupported_connect_port" ? "Forbidden" : "Bad Request");
        return;
      }

      const resolution = await resolvePublicHost(parsed.target.hostname, resolver);
      if (!resolution.ok) {
        sendProxyError(client, 403, "Forbidden");
        return;
      }

      let upstream: Socket | undefined;
      let lastError: unknown;
      for (const address of resolution.addresses) {
        try {
          // The connector receives a literal validated address, never a hostname.
          upstream = await connector(address, parsed.target.port, timeoutMs);
          break;
        } catch (error) {
          lastError = error;
        }
      }

      if (!upstream) {
        void lastError;
        sendProxyError(client, 502, "Bad Gateway");
        return;
      }

      if (client.destroyed) {
        upstream.destroy();
        return;
      }

      client.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: DLI-Egress\r\n\r\n");
      if (head.length > 0) upstream.write(head);

      upstream.on("error", () => client.destroy());
      client.on("error", () => upstream?.destroy());
      client.on("close", () => upstream?.destroy());
      upstream.on("close", () => client.destroy());

      client.resume();
      client.pipe(upstream);
      upstream.pipe(client);
    })().catch(() => sendProxyError(client, 502, "Bad Gateway"));
  });

  return server;
}
