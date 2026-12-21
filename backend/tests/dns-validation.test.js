"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { resolvePublicHost } = require("../dist/security/dns-validation");

test("resolves and returns all public DNS answers", async () => {
  const result = await resolvePublicHost("example.com", async (hostname, options) => {
    assert.equal(hostname, "example.com");
    assert.deepEqual(options, { all: true, verbatim: true });
    return [
      { address: "93.184.216.34", family: 4 },
      { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 }
    ];
  });
  assert.equal(result.ok, true);
  if (result.ok) assert.equal(result.addresses.length, 2);
});

test("rejects the entire DNS answer set if any answer is private", async () => {
  const result = await resolvePublicHost("mixed.example", async () => [
    { address: "93.184.216.34", family: 4 },
    { address: "10.0.0.8", family: 4 }
  ]);
  assert.deepEqual(result, { ok: false, code: "non_public_dns_answer" });
});

test("rejects loopback, link-local and mapped private IPv6 DNS answers", async () => {
  for (const address of ["127.0.0.1", "169.254.169.254", "::1", "fc00::1", "::ffff:127.0.0.1"]) {
    const family = address.includes(":") ? 6 : 4;
    const result = await resolvePublicHost("unsafe.example", async () => [
      { address, family }
    ]);
    assert.deepEqual(result, { ok: false, code: "non_public_dns_answer" }, address);
  }
});

test("fails closed on empty DNS answers and resolver errors", async () => {
  assert.deepEqual(
    await resolvePublicHost("empty.example", async () => []),
    { ok: false, code: "no_dns_answers" }
  );
  assert.deepEqual(
    await resolvePublicHost("broken.example", async () => { throw new Error("resolver failure"); }),
    { ok: false, code: "dns_resolution_failed" }
  );
});

test("classifies IP literals without making DNS requests", async () => {
  let resolverCalled = false;
  const resolver = async () => {
    resolverCalled = true;
    return [];
  };
  assert.deepEqual(
    await resolvePublicHost("127.0.0.1", resolver),
    { ok: false, code: "non_public_dns_answer" }
  );
  const publicResult = await resolvePublicHost("8.8.8.8", resolver);
  assert.equal(publicResult.ok, true);
  assert.equal(resolverCalled, false);
});

test("rejects DNS answer sets larger than the configured safety bound", async () => {
  const result = await resolvePublicHost("large.example", async () =>
    Array.from({ length: 65 }, (_, index) => ({
      address: `93.184.216.${index + 1}`,
      family: 4
    }))
  );
  assert.deepEqual(result, { ok: false, code: "too_many_dns_answers" });
});

test("passes an abort signal to the resolver", async () => {
  const controller = new AbortController();
  let receivedSignal;
  const result = await resolvePublicHost(
    "example.com",
    async (_hostname, _options, signal) => {
      receivedSignal = signal;
      return [{ address: "93.184.216.34", family: 4 }];
    },
    controller.signal
  );
  assert.equal(result.ok, true);
  assert.equal(receivedSignal, controller.signal);
});

