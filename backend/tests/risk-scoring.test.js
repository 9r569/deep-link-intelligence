"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { assessRisk } = require("../dist/security/risk-scoring");

const finding = (code, points, severity = "medium") => ({
  code, points, severity, title: code, detail: "Matched deterministic URL rule."
});

test("risk assessment returns a low score when no weighted indicator matches", () => {
  const result = assessRisk([]);
  assert.equal(result.score, 0);
  assert.equal(result.level, "LOW");
  assert.equal(result.confidence, "LIMITED");
});

test("risk assessment exposes the category breakdown and discounts correlated signals", () => {
  const result = assessRisk([
    finding("HTTP_NOT_ENCRYPTED", 18),
    finding("IP_LITERAL_HOST", 20),
    finding("LONG_HOSTNAME", 8, "low")
  ]);
  assert.equal(result.breakdown.length, 1);
  assert.equal(result.breakdown[0].category, "Transport and hostname");
  assert.equal(result.breakdown[0].score, 27);
  assert.equal(result.score, 27);
  assert.equal(result.level, "MEDIUM");
});

test("a score in the high band is labelled HIGH", () => {
  const result = assessRisk([finding("BRAND_DOMAIN_SUFFIX_MISMATCH", 40, "high")]);
  assert.equal(result.score, 40);
  assert.equal(result.level, "HIGH");
});

test("independent high-risk categories accumulate and critical level is explicit", () => {
  const result = assessRisk([
    finding("BRAND_DOMAIN_SUFFIX_MISMATCH", 32, "high"),
    finding("CREDENTIAL_PARAMETER_NAMES", 24, "medium"),
    finding("DOUBLE_ENCODED_URL_DELIMITER", 20, "medium")
  ]);
  assert.equal(result.score, 76);
  assert.equal(result.level, "CRITICAL");
  assert.ok(result.topFactors.length > 0);
});

test("invalid URLs are not assigned a misleading zero-risk score", () => {
  const result = assessRisk([], false);
  assert.equal(result.score, null);
  assert.equal(result.level, "UNSCORABLE");
});

test("untrusted or malformed point values cannot push the score outside 0-100", () => {
  const result = assessRisk([
    finding("OTHER_SIGNAL", Number.NaN),
    finding("OTHER_SIGNAL_2", 999)
  ]);
  assert.ok(result.score >= 0 && result.score <= 100);
});
