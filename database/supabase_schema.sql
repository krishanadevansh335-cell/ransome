-- ARGUS — Supabase PostgreSQL Schema, Atomic Claim RPC, RLS Policies, and Private Storage
-- Run in Supabase SQL Editor or via migration runner.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Core Incidents (one persistent case per ransomware event)
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    idempotency_key TEXT UNIQUE,
    external_ticket_id TEXT,
    organization_id TEXT NOT NULL DEFAULT 'default-org',
    source TEXT NOT NULL DEFAULT 'watchdog',
    host TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'NEW' CHECK (
        status IN (
            'NEW', 'OPEN', 'INVESTIGATING', 'INVESTIGATION_REQUIRED',
            'AWAITING_APPROVAL', 'IN_RESPONSE', 'RESOLVED', 'CLOSED', 'NEEDS_REVIEW'
        )
    ),
    severity TEXT NOT NULL DEFAULT 'medium',
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    ransomware_type TEXT,
    related_incident_id TEXT,
    evidence_version INTEGER NOT NULL DEFAULT 1,
    runbook_version INTEGER NOT NULL DEFAULT 0,
    report_version INTEGER NOT NULL DEFAULT 0,
    claimed_by TEXT,
    claimed_at TIMESTAMPTZ,
    lease_expires_at TIMESTAMPTZ,
    evidence_ref JSONB NOT NULL DEFAULT '{}'::jsonb,
    investigation_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    runbook_execution JSONB NOT NULL DEFAULT '{}'::jsonb,
    verification_result JSONB,
    closure_override JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Continuous Detection Events (from Laptop A WHOLE)
CREATE TABLE IF NOT EXISTS detection_events (
    event_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    idempotency_key TEXT UNIQUE,
    source_device TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Versioned Evidence Items & Private Storage Metadata
CREATE TABLE IF NOT EXISTS evidence_items (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    evidence_version INTEGER NOT NULL DEFAULT 1,
    item_type TEXT NOT NULL DEFAULT 'file',
    filename TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Versioned Stage 3 Investigation Runs
CREATE TABLE IF NOT EXISTS investigation_runs (
    run_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    evidence_version INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    triggered_rules JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_techniques JSONB NOT NULL DEFAULT '[]'::jsonb,
    result_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Structured Agent / Tool Execution Activity
CREATE TABLE IF NOT EXISTS agent_activity (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    agent_name TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    operation TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    input_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    output_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    error TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

-- 6. Stage 4/5 Response Actions & Human Approvals
CREATE TABLE IF NOT EXISTS response_actions (
    action_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    evidence_version INTEGER NOT NULL DEFAULT 1,
    runbook_version INTEGER NOT NULL DEFAULT 1,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'AWAITING_APPROVAL' CHECK (
        status IN (
            'RECOMMENDED', 'AWAITING_APPROVAL', 'APPROVED', 'REJECTED',
            'EXECUTING', 'COMPLETED', 'FAILED', 'VERIFICATION_PENDING', 'VERIFIED'
        )
    ),
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    approved_by TEXT,
    approved_at TIMESTAMPTZ,
    executed_at TIMESTAMPTZ,
    result_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Stage 7 Verification Results
CREATE TABLE IF NOT EXISTS verification_results (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('PASSED', 'FAILED', 'INCONCLUSIVE')),
    verified_on TEXT NOT NULL DEFAULT 'laptop_a',
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. Stage 8 Versioned Reports
CREATE TABLE IF NOT EXISTS incident_reports (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    report_version INTEGER NOT NULL DEFAULT 1,
    storage_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. Dual-Channel AI & Analyst Messages
CREATE TABLE IF NOT EXISTS ticket_messages (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    channel TEXT NOT NULL CHECK (channel IN ('internal_analyst', 'customer_facing')),
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'analyst', 'system')),
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. Immutable Audit Events & HMAC Nonce Replay Store
CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS used_nonces (
    nonce TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_org ON incidents(organization_id);
CREATE INDEX IF NOT EXISTS idx_incidents_lease ON incidents(status, lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_detection_events_inc ON detection_events(incident_id, detected_at);
CREATE INDEX IF NOT EXISTS idx_evidence_items_inc ON evidence_items(incident_id, evidence_version);
CREATE INDEX IF NOT EXISTS idx_agent_activity_inc ON agent_activity(incident_id, started_at);

-- Atomic Ticket Claim RPC (prevents duplicate concurrent worker execution)
CREATE OR REPLACE FUNCTION claim_next_incident(p_worker_id TEXT, p_lease_seconds INTEGER DEFAULT 120)
RETURNS SETOF incidents
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    v_id TEXT;
BEGIN
    SELECT incident_id INTO v_id
    FROM incidents
    WHERE status IN ('NEW', 'OPEN', 'INVESTIGATION_REQUIRED')
       OR (status = 'INVESTIGATING' AND lease_expires_at IS NOT NULL AND lease_expires_at < NOW())
    ORDER BY created_at ASC
    LIMIT 1
    FOR UPDATE SKIP LOCKED;

    IF v_id IS NULL THEN
        RETURN;
    END IF;

    RETURN QUERY
    UPDATE incidents
    SET status = 'INVESTIGATING',
        claimed_by = p_worker_id,
        claimed_at = NOW(),
        lease_expires_at = NOW() + make_interval(secs => p_lease_seconds),
        updated_at = NOW()
    WHERE incident_id = v_id
    RETURNING *;
END;
$$;

-- Row-Level Security (RLS)
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE detection_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE investigation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_activity ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE verification_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE ticket_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;

-- Tenant isolation for authenticated Laptop A users (cannot approve/execute response_actions)
CREATE POLICY tenant_read_own_incidents ON incidents
    FOR SELECT TO authenticated
    USING (organization_id = COALESCE(auth.jwt() ->> 'organization_id', 'default-org'));

CREATE POLICY tenant_insert_own_incidents ON incidents
    FOR INSERT TO authenticated
    WITH CHECK (organization_id = COALESCE(auth.jwt() ->> 'organization_id', 'default-org'));

CREATE POLICY tenant_read_customer_messages ON ticket_messages
    FOR SELECT TO authenticated
    USING (
        channel = 'customer_facing'
        AND EXISTS (
            SELECT 1 FROM incidents i
            WHERE i.incident_id = ticket_messages.incident_id
              AND i.organization_id = COALESCE(auth.jwt() ->> 'organization_id', 'default-org')
        )
    );

-- Private Storage Buckets (run once in Supabase)
INSERT INTO storage.buckets (id, name, public)
VALUES ('evidence-bundles', 'evidence-bundles', FALSE),
       ('incident-reports', 'incident-reports', FALSE)
ON CONFLICT (id) DO NOTHING;
