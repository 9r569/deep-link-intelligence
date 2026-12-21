"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createPinnedLookup } = require("../dist/security/pinned-lookup");

function callLookup(lookup, hostname, options) {
  return new Promise((resolve) => {
    lookup(hostname, options, (error, address, family) => {
      resolve({ error, address, family });
    });
  });
}

test("returns only the previously validated addresses without DNS", async () => {
  const lookup = createPinnedLookup("example.com", [
    { address: "93.184.216.34", family: 4 },
    { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 }
  ]);
  const all = await callLookup(lookup, "example.com", { all: true });
  assert.equal(all.error, null);
  assert.equal(all.address.length, 2);

  const ipv4 = await callLookup(lookup, "example.com", { family: 4 });
  assert.equal(ipv4.address, "93.184.216.34");
  assert.equal(ipv4.family, 4);
});

test("rejects hostname mismatch instead of performing a fresh DNS lookup", async () => {
  const lookup = createPinnedLookup("example.com", [
    { address: "93.184.216.34", family: 4 }
  ]);
  const result = await callLookup(lookup, "attacker.example", {});
  assert.equal(result.error.code, "ENOTFOUND");
});

test("rejects non-public or malformed pinned address sets at construction", () => {
  assert.throws(() => createPinnedLookup("example.com", [
    { address: "127.0.0.1", family: 4 }
  ]), /non-public or invalid/);

  assert.throws(() => createPinnedLookup("example.com", []), /at least one/);
});

test("rejects requests for an address family not in the pinned set", async () => {
  const lookup = createPinnedLookup("example.com", [
    { address: "93.184.216.34", family: 4 }
  ]);
  const result = await callLookup(lookup, "example.com", { family: 6 });
  assert.equal(result.error.code, "ENOTFOUND");
});
