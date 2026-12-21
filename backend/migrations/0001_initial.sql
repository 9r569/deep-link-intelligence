-- Deep Link Intelligence: initial persistence model
-- Store minimized scan metadata and evidence only. Never store cookies,
-- credentials, OTPs, authorization headers, page form values, or raw HTML.

-- PostgreSQL 13+ provides gen_random_uuid() in core.

CREATE TYPE scan_status AS ENUM (
  'queued',
  'running',
  'completed',
  'failed',
  'cancelled'
);

CREATE TYPE scan_verdict AS ENUM (
  'confirmed',
  'suspicious',
  'unknown',
  'not_inspected'
);

CREATE TABLE scans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  status scan_status NOT NULL DEFAULT 'queued',
  verdict scan_verdict NOT NULL DEFAULT 'unknown',
  submitted_url_redacted TEXT NOT NULL,
  hostname TEXT NOT NULL,
  scheme TEXT NOT NULL CHECK (scheme IN ('http', 'https')),
  risk_score SMALLINT CHECK (risk_score BETWEEN 0 AND 100),
  requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '30 days'),
  failure_code TEXT,
  failure_message_safe TEXT,
  CONSTRAINT scans_time_order CHECK (
    completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at
  )
);

CREATE INDEX scans_requested_at_idx ON scans (requested_at DESC);
CREATE INDEX scans_hostname_idx ON scans (hostname);
CREATE INDEX scans_expiry_idx ON scans (expires_at);

CREATE TABLE scan_evidence (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  category TEXT NOT NULL,
  verdict scan_verdict NOT NULL DEFAULT 'unknown',
  confidence NUMERIC(4,3) CHECK (confidence BETWEEN 0 AND 1),
  summary TEXT NOT NULL,
  source TEXT NOT NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  observed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX scan_evidence_scan_id_idx ON scan_evidence (scan_id);

CREATE TABLE threat_indicators (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  indicator_type TEXT NOT NULL,
  indicator_value TEXT NOT NULL,
  source TEXT NOT NULL,
  confidence NUMERIC(4,3) CHECK (confidence BETWEEN 0 AND 1),
  first_seen_at TIMESTAMPTZ,
  last_seen_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (indicator_type, indicator_value, source)
);

CREATE INDEX threat_indicators_lookup_idx
  ON threat_indicators (indicator_type, indicator_value);

-- Expiry cleanup is performed by a controlled scheduled worker, not a DB trigger.
