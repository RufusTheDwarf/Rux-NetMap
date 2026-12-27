-- Public vulnerability data. This file holds nothing about the networks of the user:
-- it can be deleted and imported again at any time.

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE feeds (
    name      TEXT PRIMARY KEY,          -- nvd-2024, nvd-modified, kev, epss, debian
    kind      TEXT NOT NULL,             -- nvd, kev, epss, osv
    published TEXT NOT NULL,             -- date given by the publisher
    imported  TEXT NOT NULL,
    source    TEXT NOT NULL,             -- address or file name
    etag      TEXT NOT NULL DEFAULT '',
    sha256    TEXT NOT NULL,
    records   INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE cves (
    id        TEXT PRIMARY KEY,
    published TEXT NOT NULL,
    modified  TEXT NOT NULL,
    state     TEXT NOT NULL,             -- status of the analysis given by the NVD
    summary   TEXT NOT NULL,
    score     REAL,
    cvss      TEXT NOT NULL DEFAULT '',  -- version of the scoring system
    vector    TEXT NOT NULL DEFAULT '',
    refs      TEXT NOT NULL DEFAULT '[]' -- [[address, tag]]
) STRICT;

CREATE TABLE products (
    id      INTEGER PRIMARY KEY,
    part    TEXT NOT NULL,
    vendor  TEXT NOT NULL,
    product TEXT NOT NULL,
    UNIQUE (part, vendor, product)
) STRICT;

CREATE TABLE affected (
    product_id INTEGER NOT NULL REFERENCES products (id),
    cve_id     TEXT NOT NULL REFERENCES cves (id) ON DELETE CASCADE,
    origin     TEXT NOT NULL,            -- nvd, or cna when only the publisher described it
    condition  TEXT NOT NULL,            -- other products that must be present, empty when none
    versions   TEXT NOT NULL,            -- [["=", version, update] or [start, open, end, open]]
    PRIMARY KEY (product_id, cve_id, origin, condition)
) STRICT, WITHOUT ROWID;
CREATE INDEX affected_cve ON affected (cve_id);

CREATE TABLE epss (
    cve_id     TEXT PRIMARY KEY,
    score      REAL NOT NULL,
    percentile REAL NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE kev (
    cve_id     TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    added      TEXT NOT NULL,
    due        TEXT NOT NULL,
    action     TEXT NOT NULL,
    ransomware INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE packages (
    ecosystem  TEXT NOT NULL,            -- Debian:12
    package    TEXT NOT NULL,            -- source package
    cve_id     TEXT NOT NULL,
    introduced TEXT NOT NULL,
    fixed      TEXT NOT NULL,            -- empty when no correction is published
    urgency    TEXT NOT NULL,
    PRIMARY KEY (ecosystem, package, cve_id, introduced)
) STRICT, WITHOUT ROWID;
