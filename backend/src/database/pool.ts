import { Pool } from "pg";

const connectionString = process.env.DATABASE_URL;
const configuredPoolMax = Number.parseInt(process.env.DB_POOL_MAX || "5", 10);
const poolMax = Number.isInteger(configuredPoolMax) &&
  configuredPoolMax >= 1 &&
  configuredPoolMax <= 20
  ? configuredPoolMax
  : 5;

export const databaseConfigured = Boolean(connectionString);

export const pool = connectionString
  ? new Pool({
      connectionString,
      max: poolMax,
      connectionTimeoutMillis: 5_000,
      idleTimeoutMillis: 30_000,
      statement_timeout: 5_000,
      query_timeout: 7_000,
      ...(process.env.DATABASE_SSL === "true"
        ? { ssl: { rejectUnauthorized: true } }
        : {})
    })
  : null;

pool?.on("error", (error) => {
  // Never log connection strings or query parameters.
  console.error("Unexpected idle PostgreSQL client error", {
    name: error.name,
    code: "DATABASE_POOL_ERROR"
  });
});
