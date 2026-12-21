import test from "node:test";
import assert from "node:assert/strict";
import { validateSubmittedUrl } from "../src/security/url-validation";

test("accepts HTTP and HTTPS while redacting sensitive URL parts", () => {
  const result = validateSubmittedUrl("https://example.com/account/reset?token=secret#section");
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.scheme, "https:");
  assert.equal(result.hostname, "example.com");
  assert.equal(result.port, 443);
  assert.equal(result.redactedUrl, "https://example.com/[path-redacted]");
  assert.equal(result.hasQuery, true);
  assert.equal(result.hasFragment, true);
});

test("accepts a public IP literal for later worker-level connection validation", () => {
  const result = validateSubmittedUrl("https://8.8.8.8/");
  assert.equal(result.ok, true);
  if (result.ok) assert.equal(result.hostIsIpLiteral, true);
});

test("rejects non-string, empty, oversized and malformed inputs", () => {
  assert.deepEqual(validateSubmittedUrl(null), { ok: false, code: "invalid_type" });
  assert.deepEqual(validateSubmittedUrl("  "), { ok: false, code: "empty_url" });
  assert.deepEqual(validateSubmittedUrl("https://example.com/" + "a".repeat(2050)), {
    ok: false, code: "url_too_long"
  });
  assert.deepEqual(validateSubmittedUrl("https://"), { ok: false, code: "invalid_url" });
});

test("rejects unsupported schemes, credentials and non-standard ports", () => {
  assert.deepEqual(validateSubmittedUrl("javascript:alert(1)"), {
    ok: false, code: "unsupported_scheme"
  });
  assert.deepEqual(validateSubmittedUrl("ftp://example.com"), {
    ok: false, code: "unsupported_scheme"
  });
  assert.deepEqual(validateSubmittedUrl("https://user:pass@example.com"), {
    ok: false, code: "embedded_credentials"
  });
  assert.deepEqual(validateSubmittedUrl("http://example.com:8080"), {
    ok: false, code: "unsupported_port"
  });
});

test("rejects local and reserved hostnames", () => {
  for (const hostname of [
    "localhost", "api.localhost", "printer.local", "db.internal",
    "router.home.arpa", "host.test"
  ]) {
    assert.deepEqual(validateSubmittedUrl(\`http://\${hostname}/\`), {
      ok: false, code: "local_hostname"
    });
  }
});

test("rejects private, loopback, link-local and special-use IPv4 literals", () => {
  for (const address of [
    "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
    "169.254.169.254", "100.64.0.1", "0.0.0.0",
    "255.255.255.255", "224.0.0.1"
  ]) {
    assert.deepEqual(validateSubmittedUrl(\`http://\${address}/\`), {
      ok: false, code: "non_public_ip"
    }, address);
  }
});

test("rejects loopback, unique-local, link-local and mapped private IPv6", () => {
  for (const address of ["[::1]", "[fc00::1]", "[fe80::1]", "[::ffff:127.0.0.1]"]) {
    assert.deepEqual(validateSubmittedUrl(\`http://\${address}/\`), {
      ok: false, code: "non_public_ip"
    }, address);
  }
});

test("normalizes integer-form IPv4 loopback before classifying it", () => {
  assert.deepEqual(validateSubmittedUrl("http://2130706433/"), {
    ok: false, code: "non_public_ip"
  });
});
