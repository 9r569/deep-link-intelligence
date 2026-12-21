# Database architecture

## Initial decision

PostgreSQL is the system of record. SQL migrations are the source of truth for schema changes. The initial schema deliberately avoids user accounts because the current product requirements do not require authentication.

## Data model

- `scans`: scan lifecycle, redacted submitted URL, hostname, verdict, timestamps and retention expiry.
- `scan_evidence`: minimized, typed evidence linked to a scan.
- `threat_indicators`: sourced indicators with confidence and expiry.

## Data minimization and privacy

- Do not persist raw query strings or URL fragments. The API must redact them before insertion.
- Never persist passwords, OTPs, cookies, authorization headers, session tokens, form values or raw page HTML.
- `details` must contain structured, bounded evidence only; validate allowed keys and size before writing.
- Reports are assembled from scan metadata and evidence; they do not contain captured secrets.
- Expired records are removed by a controlled scheduled cleanup job. Retention is not enforced by an unreviewed trigger.

## Migration policy

- Apply migrations in order using a deployment identity with only the required DDL permissions.
- Record applied migration identifiers in a future migration ledger before enabling automated production migrations.
- Test migrations against a disposable PostgreSQL database before production.
- Never run schema migrations automatically during API startup.

## Not yet connected

This migration is a repository artifact only. No Neon project or production database has been provisioned or connected.
