CREATE TABLE IF NOT EXISTS bookings (
  id TEXT PRIMARY KEY,
  booking_date TEXT NOT NULL,
  queue_number INTEGER NOT NULL,
  child_name TEXT NOT NULL,
  child_age TEXT NOT NULL,
  child_gender TEXT NOT NULL DEFAULT '',
  guardian_name TEXT NOT NULL,
  mobile TEXT NOT NULL,
  visit_type TEXT NOT NULL,
  symptoms TEXT NOT NULL DEFAULT '[]',
  symptoms_text TEXT NOT NULL DEFAULT '',
  duration TEXT NOT NULL DEFAULT '',
  fever_temp TEXT NOT NULL DEFAULT '',
  allergies TEXT NOT NULL DEFAULT '',
  current_meds TEXT NOT NULL DEFAULT '',
  danger INTEGER NOT NULL DEFAULT 0,
  consent_at TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'waiting'
    CHECK (status IN ('waiting','called','done','no_show','cancelled')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (booking_date, queue_number)
);
CREATE INDEX IF NOT EXISTS idx_bookings_date_status
  ON bookings (booking_date, status, queue_number);
CREATE INDEX IF NOT EXISTS idx_bookings_code_hash ON bookings (code_hash);
CREATE INDEX IF NOT EXISTS idx_bookings_mobile_date ON bookings (mobile, booking_date);

CREATE TABLE IF NOT EXISTS settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  daily_capacity INTEGER NOT NULL DEFAULT 60,
  avg_minutes INTEGER NOT NULL DEFAULT 10,
  accepting INTEGER NOT NULL DEFAULT 1,
  retention_days INTEGER NOT NULL DEFAULT 90
);
INSERT OR IGNORE INTO settings (id) VALUES (1);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  booking_id TEXT,
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
