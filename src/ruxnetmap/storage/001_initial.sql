-- Observations are written once and never edited. Every other device table is derived
-- from them, except the ones that hold decisions of the operator.

CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE scope_entries (
  id         INTEGER PRIMARY KEY,
  network    TEXT NOT NULL,
  label      TEXT NOT NULL DEFAULT '',
  excluded   INTEGER NOT NULL DEFAULT 0 CHECK (excluded IN (0, 1)),
  vlan       INTEGER CHECK (vlan BETWEEN 1 AND 4094),
  public_ack INTEGER NOT NULL DEFAULT 0 CHECK (public_ack IN (0, 1)),
  UNIQUE (network, excluded)
);

CREATE TABLE runs (
  id          INTEGER PRIMARY KEY,
  uid         TEXT NOT NULL UNIQUE,
  kind        TEXT NOT NULL,
  profile     TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL CHECK (status IN ('running', 'completed', 'cancelled', 'failed', 'interrupted')),
  started_at  TEXT NOT NULL,
  finished_at TEXT,
  heartbeat   TEXT,
  label       TEXT NOT NULL DEFAULT '',
  interface   TEXT NOT NULL DEFAULT '',
  vantage     TEXT NOT NULL DEFAULT '',
  targets     TEXT NOT NULL DEFAULT '[]',
  coverage    TEXT NOT NULL DEFAULT '{}',
  tools       TEXT NOT NULL DEFAULT '{}',
  options     TEXT NOT NULL DEFAULT '{}',
  notices     TEXT NOT NULL DEFAULT '[]',
  hosts_up    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX runs_by_date ON runs (started_at);

CREATE TABLE observations (
  id         INTEGER PRIMARY KEY,
  run_id     INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
  key        TEXT NOT NULL,
  ip         TEXT,
  mac        TEXT,
  state      TEXT NOT NULL,
  reason     TEXT NOT NULL DEFAULT '',
  latency_ms REAL,
  seen_at    TEXT NOT NULL,
  hops       TEXT,
  ports      TEXT,
  device_id  TEXT REFERENCES devices ON DELETE SET NULL,
  UNIQUE (run_id, key)
);
CREATE INDEX observations_by_device ON observations (device_id, seen_at);

CREATE TABLE facts (
  id             INTEGER PRIMARY KEY,
  observation_id INTEGER NOT NULL REFERENCES observations ON DELETE CASCADE,
  attribute      TEXT NOT NULL,
  value          TEXT NOT NULL,
  source         TEXT NOT NULL,
  method         TEXT NOT NULL,
  score          INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
  seen_at        TEXT NOT NULL,
  detail         TEXT
);
CREATE INDEX facts_by_observation ON facts (observation_id);

CREATE TABLE service_facts (
  id             INTEGER PRIMARY KEY,
  observation_id INTEGER NOT NULL REFERENCES observations ON DELETE CASCADE,
  proto          TEXT NOT NULL,
  port           INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
  state          TEXT NOT NULL,
  reason         TEXT NOT NULL DEFAULT '',
  name           TEXT NOT NULL DEFAULT '',
  product        TEXT NOT NULL DEFAULT '',
  version        TEXT NOT NULL DEFAULT '',
  extra          TEXT NOT NULL DEFAULT '',
  tunnel         TEXT NOT NULL DEFAULT '',
  cpe            TEXT NOT NULL DEFAULT '[]',
  tls            TEXT,
  details        TEXT NOT NULL DEFAULT '{}',
  source         TEXT NOT NULL,
  method         TEXT NOT NULL,
  score          INTEGER NOT NULL,
  seen_at        TEXT NOT NULL
);
CREATE INDEX service_facts_by_observation ON service_facts (observation_id);

CREATE TABLE link_facts (
  id          INTEGER PRIMARY KEY,
  run_id      INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
  kind        TEXT NOT NULL,
  local       TEXT NOT NULL,
  remote      TEXT NOT NULL,
  local_port  TEXT NOT NULL DEFAULT '',
  remote_port TEXT NOT NULL DEFAULT '',
  source      TEXT NOT NULL,
  method      TEXT NOT NULL,
  score       INTEGER NOT NULL,
  seen_at     TEXT NOT NULL,
  detail      TEXT
);
CREATE INDEX link_facts_by_run ON link_facts (run_id);

CREATE TABLE raw_artifacts (
  id      INTEGER PRIMARY KEY,
  run_id  INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
  kind    TEXT NOT NULL,
  name    TEXT NOT NULL,
  size    INTEGER NOT NULL,
  sha256  TEXT NOT NULL,
  content BLOB NOT NULL
);

-- Derived inventory.

CREATE TABLE devices (
  id             TEXT PRIMARY KEY,
  first_seen     TEXT NOT NULL,
  last_seen      TEXT NOT NULL,
  first_run      INTEGER REFERENCES runs ON DELETE SET NULL,
  last_run       INTEGER REFERENCES runs ON DELETE SET NULL,
  presence       TEXT NOT NULL DEFAULT 'observed',
  presence_since TEXT NOT NULL,
  presence_note  TEXT NOT NULL DEFAULT '',
  latency_ms     REAL
) WITHOUT ROWID;

CREATE TABLE device_keys (
  key        TEXT PRIMARY KEY,
  device_id  TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  pinned     INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX device_keys_by_device ON device_keys (device_id);

CREATE TABLE addresses (
  device_id  TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
  ip         TEXT NOT NULL,
  mac        TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  current    INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (device_id, ip, mac)
) WITHOUT ROWID;
CREATE INDEX addresses_by_ip ON addresses (ip, current);

CREATE TABLE attributes (
  device_id TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
  attribute TEXT NOT NULL,
  value     TEXT NOT NULL,
  level     TEXT NOT NULL,
  score     INTEGER NOT NULL,
  source    TEXT NOT NULL,
  method    TEXT NOT NULL,
  seen_at   TEXT NOT NULL,
  evidence  TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY (device_id, attribute)
) WITHOUT ROWID;

CREATE TABLE services (
  device_id   TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
  proto       TEXT NOT NULL,
  port        INTEGER NOT NULL,
  state       TEXT NOT NULL,
  name        TEXT NOT NULL DEFAULT '',
  product     TEXT NOT NULL DEFAULT '',
  version     TEXT NOT NULL DEFAULT '',
  extra       TEXT NOT NULL DEFAULT '',
  tunnel      TEXT NOT NULL DEFAULT '',
  cpe         TEXT NOT NULL DEFAULT '[]',
  tls         TEXT,
  details     TEXT NOT NULL DEFAULT '{}',
  addresses   TEXT NOT NULL DEFAULT '[]',
  source      TEXT NOT NULL,
  method      TEXT NOT NULL,
  score       INTEGER NOT NULL,
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  changed_at  TEXT NOT NULL,
  last_run    INTEGER REFERENCES runs ON DELETE SET NULL,
  PRIMARY KEY (device_id, proto, port)
) WITHOUT ROWID;
CREATE INDEX services_by_port ON services (port, state);

CREATE TABLE changes (
  id        INTEGER PRIMARY KEY,
  run_id    INTEGER REFERENCES runs ON DELETE CASCADE,
  device_id TEXT REFERENCES devices ON DELETE CASCADE,
  at        TEXT NOT NULL,
  kind      TEXT NOT NULL,
  subject   TEXT NOT NULL DEFAULT '',
  before    TEXT NOT NULL DEFAULT '',
  after     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX changes_by_date ON changes (at);
CREATE INDEX changes_by_device ON changes (device_id, at);

-- Pairs of devices that could be one machine. Nothing is merged without the operator.
CREATE TABLE suggestions (
  a         TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
  b         TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
  reason    TEXT NOT NULL,
  at        TEXT NOT NULL,
  dismissed INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (a, b),
  CHECK (a < b)
) WITHOUT ROWID;

-- Decisions of the operator. Never overwritten by an observation.

CREATE TABLE manual (
  device_id TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
  attribute TEXT NOT NULL,
  value     TEXT NOT NULL,
  at        TEXT NOT NULL,
  PRIMARY KEY (device_id, attribute)
) WITHOUT ROWID;

CREATE TABLE tags (
  device_id TEXT NOT NULL REFERENCES devices ON DELETE CASCADE,
  tag       TEXT NOT NULL,
  PRIMARY KEY (device_id, tag)
) WITHOUT ROWID;

CREATE TABLE manual_links (
  id       INTEGER PRIMARY KEY,
  a        TEXT NOT NULL,
  b        TEXT NOT NULL,
  a_port   TEXT NOT NULL DEFAULT '',
  b_port   TEXT NOT NULL DEFAULT '',
  kind     TEXT NOT NULL DEFAULT 'physical',
  note     TEXT NOT NULL DEFAULT '',
  at       TEXT NOT NULL
);

CREATE TABLE node_positions (
  view TEXT NOT NULL,
  node TEXT NOT NULL,
  x    REAL NOT NULL,
  y    REAL NOT NULL,
  PRIMARY KEY (view, node)
) WITHOUT ROWID;

CREATE TABLE policies (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE,
  definition TEXT NOT NULL,
  enabled    INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE maintenance (
  id     INTEGER PRIMARY KEY,
  days   TEXT NOT NULL DEFAULT '',   -- every week: digits from 1, Monday, to 7. Empty for one period
  start  TEXT NOT NULL,              -- date in UTC, or hour and minute of the local time every week
  end    TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',   -- address or network, empty for every monitor
  note   TEXT NOT NULL DEFAULT ''
);

-- Findings keep their treatment state between evaluations.

CREATE TABLE findings (
  id          TEXT PRIMARY KEY,
  rule        TEXT NOT NULL,
  kind        TEXT NOT NULL,
  severity    TEXT NOT NULL,
  score       INTEGER NOT NULL,
  device_id   TEXT REFERENCES devices ON DELETE CASCADE,
  service     TEXT NOT NULL DEFAULT '',
  subject     TEXT NOT NULL DEFAULT '',
  params      TEXT NOT NULL DEFAULT '{}',
  evidence    TEXT NOT NULL DEFAULT '[]',
  source      TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL DEFAULT 'new',
  note        TEXT NOT NULL DEFAULT '',
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  resolved_at TEXT,
  last_run    INTEGER REFERENCES runs ON DELETE SET NULL
) WITHOUT ROWID;
CREATE INDEX findings_by_device ON findings (device_id);

CREATE TABLE finding_events (
  id         INTEGER PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES findings ON DELETE CASCADE,
  at         TEXT NOT NULL,
  before     TEXT NOT NULL,
  after      TEXT NOT NULL,
  actor      TEXT NOT NULL,
  note       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE snapshots (
  id      INTEGER PRIMARY KEY,
  run_id  INTEGER REFERENCES runs ON DELETE SET NULL,
  at      TEXT NOT NULL,
  label   TEXT NOT NULL DEFAULT '',
  kept    INTEGER NOT NULL DEFAULT 0,
  devices INTEGER NOT NULL,
  content BLOB NOT NULL
);

-- Monitoring chosen by the operator. The state is the one that enough checks confirmed.

CREATE TABLE monitors (
  id         INTEGER PRIMARY KEY,
  kind       TEXT NOT NULL,
  target     TEXT NOT NULL,              -- address, or network compared with the inventory
  port       INTEGER NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
  name       TEXT NOT NULL DEFAULT '',   -- name asked to a TLS service
  period_s   INTEGER NOT NULL CHECK (period_s >= 30),
  limits     TEXT NOT NULL DEFAULT '{}',
  enabled    INTEGER NOT NULL DEFAULT 1,
  state      TEXT NOT NULL DEFAULT 'unknown',
  since      TEXT NOT NULL DEFAULT '',   -- first check that showed this state
  told       TEXT NOT NULL DEFAULT '',   -- state of the last alert, empty when nothing was said
  known      TEXT NOT NULL DEFAULT '[]', -- differences with the inventory already reported
  checked_at TEXT NOT NULL DEFAULT '',
  worked_at  TEXT NOT NULL DEFAULT '',
  last       TEXT,                       -- text of the last result
  UNIQUE (kind, target, port, name)
);

CREATE TABLE samples (
  monitor_id INTEGER NOT NULL REFERENCES monitors ON DELETE CASCADE,
  at         TEXT NOT NULL,
  ok         INTEGER NOT NULL CHECK (ok IN (0, 1)),
  latency_ms REAL,
  jitter_ms  REAL,
  loss       REAL,
  planned    INTEGER NOT NULL DEFAULT 0, -- taken during a maintenance window
  PRIMARY KEY (monitor_id, at)
) WITHOUT ROWID;

CREATE TABLE alerts (
  id         INTEGER PRIMARY KEY,
  monitor_id INTEGER REFERENCES monitors ON DELETE CASCADE,   -- nothing for this computer itself
  at         TEXT NOT NULL,              -- when it was confirmed
  since      TEXT NOT NULL,              -- when it began
  state      TEXT NOT NULL,
  text       TEXT NOT NULL,
  details    TEXT NOT NULL DEFAULT '[]',
  seen       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX alerts_by_date ON alerts (at);

CREATE TABLE diagnostic_runs (
  id     INTEGER PRIMARY KEY,
  at     TEXT NOT NULL,
  kind   TEXT NOT NULL,
  title  TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL
);

CREATE TABLE reports (
  id     INTEGER PRIMARY KEY,
  at     TEXT NOT NULL,
  kind   TEXT NOT NULL,
  format TEXT NOT NULL,
  path   TEXT NOT NULL,
  sha256 TEXT NOT NULL
);
