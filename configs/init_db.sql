CREATE TABLE IF NOT EXISTS raw_logs (
    id              BIGSERIAL PRIMARY KEY,
    source_type     VARCHAR(50) NOT NULL,
    timestamp       TIMESTAMPTZ NOT NULL,
    src_ip          VARCHAR(45),
    dst_ip          VARCHAR(45),
    method          VARCHAR(10),
    uri             TEXT,
    status_code     INTEGER,
    bytes_sent      INTEGER,
    user_agent      TEXT,
    protocol        VARCHAR(20),
    src_port        INTEGER,
    dst_port        INTEGER,
    geo             JSONB,
    reputation      JSONB,
    uri_meta        JSONB,
    user_agent_info JSONB,
    extra           JSONB,
    raw_line        TEXT,
    enriched_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_raw_logs_timestamp ON raw_logs (timestamp);
CREATE INDEX IF NOT EXISTS idx_raw_logs_src_ip ON raw_logs (src_ip);
CREATE INDEX IF NOT EXISTS idx_raw_logs_source_type ON raw_logs (source_type);
CREATE INDEX IF NOT EXISTS idx_raw_logs_status ON raw_logs (status_code);

CREATE TABLE IF NOT EXISTS src_ips (
    ip          VARCHAR(45) PRIMARY KEY,
    first_seen  TIMESTAMPTZ DEFAULT NOW(),
    last_seen   TIMESTAMPTZ DEFAULT NOW(),
    event_count BIGINT DEFAULT 1,
    is_malicious BOOLEAN DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGSERIAL PRIMARY KEY,
    agent       VARCHAR(50),
    action      VARCHAR(100),
    details     JSONB,
    created_at  TIMESTAMPTZ DEFAULT NOW()
);
