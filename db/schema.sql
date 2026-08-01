-- phishing-hunter schema
-- Run once against your Postgres database (Neon SQL editor, psql, whatever).
-- Safe to re-run: every statement is idempotent.

CREATE TABLE IF NOT EXISTS domains (
  id             SERIAL PRIMARY KEY,
  domain         TEXT UNIQUE NOT NULL,
  -- Which watched brand triggered the detection.
  keyword        TEXT NOT NULL,
  -- 0 = literal substring hit, >0 = Levenshtein distance of the fuzzy match.
  match_distance SMALLINT NOT NULL DEFAULT 0,
  first_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- entry_timestamp from the Certificate Transparency log.
  cert_issued    TIMESTAMPTZ,
  status         TEXT NOT NULL DEFAULT 'new',
  notes          TEXT,
  last_inspect   TIMESTAMPTZ,
  inspect_data   JSONB,

  CONSTRAINT domains_status_check
    CHECK (status IN ('new', 'confirmed', 'false_positive', 'taken_down')),
  CONSTRAINT domains_notes_length CHECK (notes IS NULL OR length(notes) <= 4000)
);

CREATE INDEX IF NOT EXISTS idx_domains_first_seen ON domains (first_seen DESC);
CREATE INDEX IF NOT EXISTS idx_domains_status ON domains (status);

CREATE TABLE IF NOT EXISTS scan_log (
  id           SERIAL PRIMARY KEY,
  ran_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  terms_ok     INT NOT NULL,
  terms_failed INT NOT NULL,
  new_domains  INT NOT NULL,
  duration_ms  INT
);

CREATE INDEX IF NOT EXISTS idx_scan_log_ran_at ON scan_log (ran_at DESC);

-- Fixed-window rate limiting. `bucket` is a salted SHA-256 prefix of the
-- client IP, never the address itself, so this table holds no PII.
CREATE TABLE IF NOT EXISTS rate_limit (
  bucket       TEXT PRIMARY KEY,
  hits         INT NOT NULL DEFAULT 0,
  window_start TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_window ON rate_limit (window_start);
