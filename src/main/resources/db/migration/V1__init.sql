-- A host is "the thing the engineer asked about": the target string as validated and normalised.
CREATE TABLE host (
    id          BIGSERIAL PRIMARY KEY,
    target      TEXT        NOT NULL UNIQUE,
    target_type TEXT        NOT NULL,         -- HOSTNAME | IPV4 | IPV6
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE scan (
    -- UUID: client-visible, leaks no volume information, and can be generated before insert.
    id             UUID        PRIMARY KEY,
    host_id        BIGINT      NOT NULL REFERENCES host(id),
    -- A hostname can point at a different machine between scans. Diffing across that is
    -- misleading, so we record what we actually scanned and surface a change in the diff.
    resolved_ip    INET,                        -- NULL until resolution succeeds
    status         TEXT        NOT NULL,        -- QUEUED RUNNING COMPLETED FAILED TIMED_OUT
    scan_type      TEXT        NOT NULL,        -- TCP_CONNECT | TCP_SYN | UDP
    -- The most important column in the schema. Without recording what was scanned, a diff
    -- cannot tell "this port closed" from "we didn't look at this port this time".
    port_range     TEXT        NOT NULL,        -- what we actually looked at, e.g. '1-1024'
    requested_at   TIMESTAMPTZ NOT NULL,
    started_at     TIMESTAMPTZ,
    completed_at   TIMESTAMPTZ,
    duration_ms    BIGINT,
    -- nmap output varies between versions: a diff spanning an upgrade may be a tool artefact.
    nmap_version   TEXT,
    failure_reason TEXT,
    -- The raw nmap XML (in a small JSON envelope with exit code, elapsed time and argv).
    -- Parsed rows serve queries; the raw output lets a future parser fix be replayed
    -- against historical scans. Both are stored deliberately.
    raw_output     JSONB
);

-- Serves both "recent scans for host" and "last two completed scans for diff".
-- Partial index: failed and timed-out scans must never enter history or a diff, and the
-- queries that use this index have to repeat the predicate, which makes that visible.
CREATE INDEX idx_scan_host_completed
    ON scan (host_id, completed_at DESC)
    WHERE status = 'COMPLETED';

-- Supports the in-flight idempotency check (reuse a QUEUED/RUNNING scan for the same request).
CREATE INDEX idx_scan_host_active
    ON scan (host_id)
    WHERE status IN ('QUEUED', 'RUNNING');

-- One row per port whose state nmap reported. A port with no row is "unknown", not "closed".
CREATE TABLE port_result (
    scan_id  UUID NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
    port     INT  NOT NULL,
    protocol TEXT NOT NULL,                     -- TCP | UDP
    state    TEXT NOT NULL,                     -- OPEN CLOSED FILTERED OPEN_FILTERED ...
    service  TEXT,
    version  TEXT,
    PRIMARY KEY (scan_id, port, protocol)
);
