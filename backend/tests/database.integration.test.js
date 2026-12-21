"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { Client } = require("pg");
const { randomBytes } = require("node:crypto");
const { buildApp } = require("../dist/app");

const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) {
  process.stdout.write("Skipping PostgreSQL integration checks: DATABASE_URL is not set.\n");
}

function applyMigrations() {
  const result = spawnSync(process.execPath, ["backend/scripts/migrate.js"], {
    cwd: process.cwd(),
    env: process.env,
    encoding: "utf8",
    timeout: 30_000
  });
  if (result.error || result.status !== 0) {
    throw new Error("Migration runner failed: " + (result.error?.message || result.stderr || "unknown failure"));
  }
  return result.stdout;
}

async function expectConstraintFailure(client, query, values) {
  let failed = false;
  try {
    await client.query(query, values);
  } catch (error) {
    if (error.code !== "23514") throw error;
    failed = true;
  }
  assert.equal(failed, true, "expected a database CHECK constraint to reject invalid data");
}

async function main() {
  const firstRun = applyMigrations();
  const secondRun = applyMigrations();
  assert.match(firstRun, /Applied 0001_initial\.sql/);
  assert.match(firstRun, /Applied 0002_data_bounds\.sql/);
  assert.equal(secondRun.trim(), "", "second migration run must be idempotent");

  const client = new Client({
    connectionString: databaseUrl,
    connectionTimeoutMillis: 5_000,
    ...(process.env.DATABASE_SSL === "true"
      ? { ssl: { rejectUnauthorized: true } }
      : {})
  });

  await client.connect();
  try {
    const migrationRows = await client.query(
      "SELECT migration_name FROM schema_migrations ORDER BY migration_name"
    );
    assert.deepEqual(
      migrationRows.rows.map((row) => row.migration_name),
      ["0001_initial.sql", "0002_data_bounds.sql"]
    );

    const scan = await client.query(
      `INSERT INTO scans
        (submitted_url_redacted, hostname, scheme, risk_score)
       VALUES ($1, $2, $3, $4)
       RETURNING id, status, verdict, expires_at`,
      ["https://example.com/[path-redacted]", "example.com", "https", 10]
    );
    const scanRow = scan.rows[0];
    assert.equal(scanRow.status, "queued");
    assert.equal(scanRow.verdict, "unknown");
    assert.ok(scanRow.expires_at);

    const evidence = await client.query(
      `INSERT INTO scan_evidence
        (scan_id, category, summary, source, details, confidence)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6)
       RETURNING id`,
      [scanRow.id, "url", "Preliminary syntax validation only", "dli-validator", JSON.stringify({ inspected: false }), 0.5]
    );
    assert.ok(evidence.rows[0].id);

    await expectConstraintFailure(
      client,
      `INSERT INTO scans (submitted_url_redacted, hostname, scheme)
       VALUES ($1, $2, $3)`,
      ["file:///etc/passwd", "example.com", "file"]
    );
    await expectConstraintFailure(
      client,
      `INSERT INTO scans (submitted_url_redacted, hostname, scheme, risk_score)
       VALUES ($1, $2, $3, $4)`,
      ["https://example.com", "example.com", "https", 101]
    );
    await expectConstraintFailure(
      client,
      `INSERT INTO scan_evidence (scan_id, category, summary, source, details)
       VALUES ($1, $2, $3, $4, $5::jsonb)`,
      [scanRow.id, "url", "oversized", "test", JSON.stringify({ blob: randomBytes(40_000).toString("hex") })]
    );

    await client.query("DELETE FROM scans WHERE id = $1", [scanRow.id]);
    const cascade = await client.query(
      "SELECT count(*)::int AS count FROM scan_evidence WHERE scan_id = $1",
      [scanRow.id]
    );
    assert.equal(cascade.rows[0].count, 0);
  } finally {
    await client.end();
  }

  const firstApp = buildApp();
  const secondApp = buildApp();
  let firstAppClosed = false;
  try {
    const health = await firstApp.inject({ method: "GET", url: "/api/health" });
    assert.equal(health.statusCode, 200);
    assert.equal(health.json().database, "CONFIGURED");
    assert.equal(health.json().scanEngine, "CONFIGURED");
    assert.equal(health.json().scanMode, "STATIC_ONLY");
    assert.equal(health.json().remoteFetching, false);

    const firstReadiness = await firstApp.inject({ method: "GET", url: "/api/ready" });
    assert.equal(firstReadiness.statusCode, 200);
    assert.equal(firstReadiness.json().dependencies.database, "ok");

    await firstApp.close();
    firstAppClosed = true;
    const secondReadiness = await secondApp.inject({ method: "GET", url: "/api/ready" });
    assert.equal(secondReadiness.statusCode, 200);
    assert.equal(secondReadiness.json().dependencies.database, "ok");
  } finally {
    if (!firstAppClosed) await firstApp.close();
    await secondApp.close();
  }

  process.stdout.write("Database migration integration tests passed.\n");
}

if (databaseUrl) {
  main().catch((error) => {
    process.stderr.write("Database integration test failed: " + error.message + "\n");
    process.exitCode = 1;
  });
}
