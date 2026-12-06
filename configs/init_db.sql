-- Multi-Agent Security Collector schema.
--
-- raw_logs is partitioned by month on timestamp (RANGE).
-- init.sql runs only when the PostgreSQL data directory is empty.
-- If this volume was created by an older unpartitioned raw_logs, recreate it:
--   docker compose down -v
--   docker compose up -d postgres
-- That deletes stored events. Do it once when moving to the partitioned schema.
--
-- Read contract for the diploma analytical core (ИАСБ): view iasb_events.
-- The analytical core is not part of this repository. It should SELECT from
-- iasb_events (or raw_logs) and must not write.

CREATE TABLE IF NOT EXISTS raw_logs (
    id              BIGSERIAL,
    source_type     VARCHAR(50) NOT NULL,
    timestamp       TIMESTAMPTZ NOT NULL,
    src_ip          VARCHAR(45),
    dst_ip          VARCHAR(45),
    method          VARCHAR(10),
    uri             TEXT,
    status_code     INTEGER,
    bytes_sent      BIGINT,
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
    created_at      TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (id, timestamp)
) PARTITION BY RANGE (timestamp);

-- Monthly partitions for the course/diploma window, plus a default bucket so
-- an unexpected timestamp is stored instead of rejected.
DO $$
DECLARE
    month_start date := DATE '2024-01-01';
    month_end date := DATE '2028-01-01';
    cursor_month date;
    part_name text;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_partitioned_table
        WHERE partrelid = 'public.raw_logs'::regclass
    ) THEN
        RAISE NOTICE 'raw_logs exists but is not partitioned; skip partition creation. Recreate the volume to apply RANGE partitions.';
        RETURN;
    END IF;

    cursor_month := month_start;
    WHILE cursor_month < month_end LOOP
        part_name := format('raw_logs_%s', to_char(cursor_month, 'YYYY_MM'));
        EXECUTE format(
            'CREATE TABLE IF NOT EXISTS %I PARTITION OF raw_logs FOR VALUES FROM (%L) TO (%L)',
            part_name,
            cursor_month,
            cursor_month + INTERVAL '1 month'
        );
        cursor_month := (cursor_month + INTERVAL '1 month')::date;
    END LOOP;

    CREATE TABLE IF NOT EXISTS raw_logs_default PARTITION OF raw_logs DEFAULT;
END $$;

CREATE INDEX IF NOT EXISTS idx_raw_logs_timestamp ON raw_logs (timestamp);
CREATE INDEX IF NOT EXISTS idx_raw_logs_src_ip ON raw_logs (src_ip);
CREATE INDEX IF NOT EXISTS idx_raw_logs_source_type ON raw_logs (source_type);
CREATE INDEX IF NOT EXISTS idx_raw_logs_src_ip_timestamp ON raw_logs (src_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_raw_logs_source_type_timestamp ON raw_logs (source_type, timestamp);
CREATE INDEX IF NOT EXISTS idx_raw_logs_status ON raw_logs (status_code);

-- Stable SELECT contract for ИАСБ. Column set is the enriched event.
CREATE OR REPLACE VIEW iasb_events AS
SELECT
    id,
    source_type,
    timestamp,
    src_ip,
    dst_ip,
    method,
    uri,
    status_code,
    bytes_sent,
    user_agent,
    protocol,
    src_port,
    dst_port,
    geo,
    reputation,
    uri_meta,
    user_agent_info,
    extra,
    raw_line,
    enriched_at,
    created_at,
    extra->>'dataset' AS dataset,
    extra->>'attack_label' AS attack_label,
    extra->>'attack_name' AS attack_name
FROM raw_logs
OFFSET 0;

COMMENT ON VIEW iasb_events IS
    'SELECT contract for the diploma analytical core (ИАСБ). OFFSET 0 keeps the view from auto-updates.';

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
