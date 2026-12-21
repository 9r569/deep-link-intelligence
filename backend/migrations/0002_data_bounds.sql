-- Bound persisted values to keep reports and metadata predictable.
-- This migration adds constraints without changing the immutable initial schema.

ALTER TABLE scans
  ADD CONSTRAINT scans_redacted_url_length
    CHECK (char_length(submitted_url_redacted) BETWEEN 1 AND 4096),
  ADD CONSTRAINT scans_hostname_length
    CHECK (char_length(hostname) BETWEEN 1 AND 253),
  ADD CONSTRAINT scans_failure_code_length
    CHECK (failure_code IS NULL OR char_length(failure_code) <= 128),
  ADD CONSTRAINT scans_failure_message_length
    CHECK (failure_message_safe IS NULL OR char_length(failure_message_safe) <= 1024);

ALTER TABLE scan_evidence
  ADD CONSTRAINT evidence_category_length
    CHECK (char_length(category) BETWEEN 1 AND 64),
  ADD CONSTRAINT evidence_summary_length
    CHECK (char_length(summary) BETWEEN 1 AND 4096),
  ADD CONSTRAINT evidence_source_length
    CHECK (char_length(source) BETWEEN 1 AND 512),
  ADD CONSTRAINT evidence_details_object
    CHECK (jsonb_typeof(details) = 'object'),
  ADD CONSTRAINT evidence_details_size
    CHECK (pg_column_size(details) <= 32768);

ALTER TABLE threat_indicators
  ADD CONSTRAINT threat_indicator_type_length
    CHECK (char_length(indicator_type) BETWEEN 1 AND 64),
  ADD CONSTRAINT threat_indicator_value_length
    CHECK (char_length(indicator_value) BETWEEN 1 AND 2048),
  ADD CONSTRAINT threat_indicator_source_length
    CHECK (char_length(source) BETWEEN 1 AND 512);
