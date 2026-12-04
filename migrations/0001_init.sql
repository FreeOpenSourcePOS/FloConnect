-- Global directory. No report, order or customer data is stored here.
CREATE TABLE stores (
  store_id        TEXT PRIMARY KEY,
  product         TEXT NOT NULL,
  created_at      INTEGER NOT NULL,
  last_connect_at INTEGER,
  app_version     TEXT,
  status          TEXT NOT NULL DEFAULT 'active'
);

CREATE TABLE pairing_codes (
  code_hash  TEXT PRIMARY KEY,
  store_id   TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX idx_codes_exp ON pairing_codes(expires_at);

-- Operator settings, changeable without a deploy:
--   UPDATE settings SET v = '1000' WHERE k = 'enroll_daily_cap';
CREATE TABLE settings (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

-- New stores enrolled per UTC day (the one global counter).
CREATE TABLE enroll_counts (
  day TEXT PRIMARY KEY,
  n   INTEGER NOT NULL
);
