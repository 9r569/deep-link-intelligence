import { Pool } from "pg";

export function createDatabasePool(): Pool | null {
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) return null;

  const configuredPoolMax = Number.parseInt(process.env.DB_POOL_MAX || "5", 10);
  const poolMax = Number.isInteger(configuredPoolMax) &&
    configuredPoolMax >= 1 &&
    configuredPoolMax <= 20
    ? configuredPoolMax
    : 5;

  const pool = new Pool({
    connectionString,
    max: poolMax,
    connectionTimeoutMillis: 5_000,
    idleTimeoutMillis: 30_000,
    statement_timeout: 5_000,
    query_timeout: 7_000,
    ...(process.env.DATABASE_SSL === "true"
      ? { ssl: { rejectUnauthorized: true } }
      : {})
  });

  pool.on("error", (error) => {
    // Never log connection strings or query parameters.
    console.error("Unexpected idle PostgreSQL client error", {
      name: error.name,
      code: "DATABASE_POOL_ERROR"
    });
  });

  return pool;
}
