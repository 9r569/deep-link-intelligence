"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const net = require("node:net");
const { PassThrough } = require("node:stream");

function withTimeout(promise, timeoutMs, message) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    })
  ]).finally(() => clearTimeout(timer));
}

function trackServerSockets(server) {
  const sockets = new Set();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  return async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  };
}
const {
  createEgressProxyServer,
  parseConnectAuthority
} = require("../dist/security/egress-proxy");

test("parses strict HTTPS CONNECT authorities and canonicalizes IDNs", () => {
  assert.deepEqual(parseConnectAuthority("example.com:443"), {
    ok: true,
    target: { hostname: "example.com", port: 443, isIpLiteral: false }
  });
  assert.deepEqual(parseConnectAuthority("bücher.example:443"), {
    ok: true,
    target: { hostname: "xn--bcher-kva.example", port: 443, isIpLiteral: false }
  });
  assert.deepEqual(parseConnectAuthority("[2606:2800:220:1:248:1893:25c8:1946]:443"), {
    ok: true,
    target: {
      hostname: "2606:2800:220:1:248:1893:25c8:1946",
      port: 443,
      isIpLiteral: true
    }
  });
});

test("rejects malformed authorities, credentials, paths and unsupported ports", () => {
  for (const authority of [
    "", "example.com/path", "user@example.com:443",
    "example.com:443?x=1", "example.com:443#fragment",
    "example.com,evil.example:443", "bad host:443", "example.com:abc"
  ]) {
    assert.equal(parseConnectAuthority(authority).ok, false, authority);
  }
  assert.deepEqual(parseConnectAuthority("example.com:8443"), {
    ok: false, code: "unsupported_connect_port"
  });
});

test("rejects unsafe DNS answer sets without invoking the connector", async () => {
  let connectorCalled = false;
  const server = createEgressProxyServer({
    resolver: async () => [
      { address: "93.184.216.34", family: 4 },
      { address: "169.254.169.254", family: 4 }
    ],
    connector: async () => {
      connectorCalled = true;
      return new PassThrough();
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const response = await new Promise((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1",
      port: address.port,
      method: "CONNECT",
      path: "metadata.example:443"
    });
    request.once("connect", (res, socket) => {
      socket.destroy();
      resolve(res.statusCode);
    });
    request.once("error", reject);
    request.end();
  });

  assert.equal(response, 403);
  assert.equal(connectorCalled, false);
  await new Promise((resolve) => server.close(resolve));
});

test("connects only to a validated literal IP and establishes a blind tunnel", async () => {
  let connectedAddress;
  const upstream = new PassThrough();
  const server = createEgressProxyServer({
    resolver: async (hostname, options) => {
      assert.equal(hostname, "public.example");
      assert.deepEqual(options, { all: true, verbatim: true });
      return [{ address: "93.184.216.34", family: 4 }];
    },
    connector: async (address, port, timeoutMs) => {
      connectedAddress = { ...address, port, timeoutMs };
      return upstream;
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const status = await new Promise((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1",
      port: address.port,
      method: "CONNECT",
      path: "public.example:443"
    });
    request.once("connect", (res, socket) => {
      socket.destroy();
      resolve(res.statusCode);
    });
    request.once("error", reject);
    request.end();
  });

  assert.equal(status, 200);
  assert.deepEqual(connectedAddress, {
    address: "93.184.216.34",
    family: 4,
    port: 443,
    timeoutMs: 5000
  });
  await new Promise((resolve) => server.close(resolve));
});

test("rejects non-CONNECT HTTP requests rather than acting as an open proxy", async () => {
  const server = createEgressProxyServer({
    resolver: async () => [{ address: "93.184.216.34", family: 4 }],
    connector: async () => new PassThrough()
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();

  const status = await new Promise((resolve, reject) => {
    http.get({ host: "127.0.0.1", port: address.port, path: "http://public.example/" }, (res) => {
      res.resume();
      res.once("end", () => resolve(res.statusCode));
    }).once("error", reject);
  });

  assert.equal(status, 405);
  await new Promise((resolve) => server.close(resolve));
});


test("DNS timeout cancels outstanding resolver work and fails closed", { timeout: 10_000 }, async () => {
  let connectorCalled = false;
  let resolverCancelled = false;
  const server = createEgressProxyServer({
    dnsTimeoutMs: 100,
    resolver: async (_hostname, _options, signal) => new Promise((_resolve, reject) => {
      signal.addEventListener("abort", () => {
        resolverCancelled = true;
        reject(new Error("DNS query cancelled"));
      }, { once: true });
    }),
    connector: async () => {
      connectorCalled = true;
      return new PassThrough();
    }
  });
  const closeServer = trackServerSockets(server);

  try {
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    const result = await withTimeout(new Promise((resolve, reject) => {
      const request = http.request({
        host: "127.0.0.1",
        port: address.port,
        method: "CONNECT",
        path: "slow-dns.example:443"
      });
      request.once("connect", (res, socket) => {
        socket.destroy();
        resolve(res.statusCode);
      });
      request.once("error", reject);
      request.end();
    }), 3_000, "Timed out waiting for proxy DNS timeout response.");

    assert.equal(result, 502);
    assert.equal(resolverCancelled, true);
    assert.equal(connectorCalled, false);
  } finally {
    await closeServer();
  }
});

test("rejects unsafe proxy timeout configuration", () => {
  assert.throws(() => createEgressProxyServer({ dnsTimeoutMs: 10 }));
  assert.throws(() => createEgressProxyServer({ tunnelIdleTimeoutMs: 500 }));
  assert.throws(() => createEgressProxyServer({ connectTimeoutMs: 60_000 }));
});


test("client disconnect cancels pending DNS and releases CONNECT capacity", { timeout: 10_000 }, async () => {
  let markResolverStarted;
  let markResolverCancelled;
  let resolverCancelled = false;
  const resolverStarted = new Promise((resolve) => { markResolverStarted = resolve; });
  const resolverCancelledPromise = new Promise((resolve) => { markResolverCancelled = resolve; });
  const server = createEgressProxyServer({
    maxConcurrentConnects: 1,
    dnsTimeoutMs: 5_000,
    resolver: async (hostname, _options, signal) => {
      if (hostname === "first.example") {
        markResolverStarted();
        return new Promise((_resolve, reject) => {
          signal.addEventListener("abort", () => {
            resolverCancelled = true;
            markResolverCancelled();
            reject(new Error("client disconnected"));
          }, { once: true });
        });
      }
      return [{ address: "93.184.216.34", family: 4 }];
    },
    connector: async () => new PassThrough()
  });
  const closeServer = trackServerSockets(server);

  try {
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    // Use a raw TCP socket so the test destroys the exact CONNECT client
    // socket rather than relying on ClientRequest's internal socket lifecycle.
    const first = net.connect(address.port, "127.0.0.1");
    first.on("error", () => {});
    const firstSocketClosed = new Promise((resolve) => first.once("close", resolve));
    first.once("connect", () => {
      first.write("CONNECT first.example:443 HTTP/1.1\\r\\nHost: first.example:443\\r\\n\\r\\n");
    });
    await withTimeout(resolverStarted, 2_000, "First DNS resolver did not start.");
    first.destroy();
    await withTimeout(firstSocketClosed, 2_000, "First client socket did not close.");
    await withTimeout(resolverCancelledPromise, 2_000, "Server did not cancel DNS after client disconnect.");

    assert.equal(resolverCancelled, true);

    const secondStatus = await withTimeout(new Promise((resolve, reject) => {
      const second = http.request({
        host: "127.0.0.1", port: address.port, method: "CONNECT", path: "second.example:443"
      });
      second.once("connect", (res, socket) => {
        socket.destroy();
        resolve(res.statusCode);
      });
      second.once("error", reject);
      second.end();
    }), 2_000, "Second CONNECT did not receive a response.");

    assert.equal(secondStatus, 200);
  } finally {
    await closeServer();
  }
});

test("rejects unsafe concurrent CONNECT limits", () => {
  assert.throws(() => createEgressProxyServer({ maxConcurrentConnects: 0 }));
  assert.throws(() => createEgressProxyServer({ maxConcurrentConnects: 4097 }));
});


test("closes a tunnel when its bidirectional byte budget is exceeded", async () => {
  const upstream = new PassThrough();
  const server = createEgressProxyServer({
    maxTunnelBytes: 1024,
    resolver: async () => [{ address: "93.184.216.34", family: 4 }],
    connector: async () => upstream
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const closed = await new Promise((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1", port: address.port, method: "CONNECT", path: "public.example:443"
    });
    request.once("connect", (_response, socket) => {
      socket.once("close", () => resolve(true));
      socket.write(Buffer.alloc(1025));
    });
    request.once("error", reject);
    request.end();
  });
  assert.equal(closed, true);
  await new Promise((resolve) => server.close(resolve));
});

test("rejects unsafe tunnel byte budgets", () => {
  assert.throws(() => createEgressProxyServer({ maxTunnelBytes: 100 }));
  assert.throws(() => createEgressProxyServer({ maxTunnelBytes: 2 ** 31 }));
});


test("enforces an aggregate active-tunnel byte budget across CONNECT requests", async () => {
  const upstreams = [new PassThrough(), new PassThrough()];
  let upstreamIndex = 0;
  const server = createEgressProxyServer({
    maxTunnelBytes: 2048,
    maxActiveTunnelBytes: 1024,
    resolver: async () => [{ address: "93.184.216.34", family: 4 }],
    connector: async () => upstreams[upstreamIndex++]
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();

  const openTunnel = () => new Promise((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1", port: address.port, method: "CONNECT", path: "public.example:443"
    });
    request.once("connect", (_response, socket) => resolve(socket));
    request.once("error", reject);
    request.end();
  });

  const first = await openTunnel();
  const second = await openTunnel();
  const secondClosed = new Promise((resolve) => second.once("close", resolve));
  upstreams[0].write(Buffer.alloc(700));
  upstreams[1].write(Buffer.alloc(700));
  await Promise.race([secondClosed, new Promise((resolve) => setTimeout(resolve, 250))]);

  assert.equal(second.destroyed, true);
  first.destroy();
  second.destroy();
  upstreams.forEach((upstream) => upstream.destroy());
  await new Promise((resolve) => server.close(resolve));
});

test("rejects unsafe aggregate active-tunnel byte budgets", () => {
  assert.throws(() => createEgressProxyServer({ maxActiveTunnelBytes: 100 }));
  assert.throws(() => createEgressProxyServer({ maxActiveTunnelBytes: 5 * 1024 * 1024 * 1024 }));
});
