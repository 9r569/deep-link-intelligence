# PostgreSQL database layer

## Connection

Set `DATABASE_URL` in the backend runtime environment. Never commit real credentials.
Optional `DATABASE_SSL=true` enables TLS with certificate verification. Do not disable certificate verification in production.

Pool limits and timeouts are deliberately conservative. The API does not create or migrate schema during startup.

## Migrations

Run `npm run db:migrate` as a separate deployment step after reviewing the migration.
The runner:
- acquires a PostgreSQL advisory lock to prevent concurrent migration runs;
- applies ordered migrations transactionally;
- records SHA-256 checksums in `schema_migrations`;
- refuses to silently accept edits to already-applied migrations.

Use a deployment database role with reviewed DDL permissions. The application runtime role should have only the DML permissions it needs.

## Initial data model

- `scans`: minimized scan lifecycle metadata and redacted URL components.
- `scan_evidence`: bounded, structured evidence linked to scans.
- `threat_indicators`: sourced threat indicators and confidence metadata.

Never store credentials, OTPs, cookies, authorization headers, session tokens, form values, raw HTML, or unredacted query strings/fragments.

## Current limitations

The migration runner and pool are implemented. GitHub Actions runs migration and API-readiness integration checks against an ephemeral PostgreSQL 16 service. No production database has been provisioned or configured; production database rollout remains pending.
