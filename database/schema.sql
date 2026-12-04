-- Production-quality MySQL Schema for AI Ransomware Early Detection System

-- 1. Users Table
CREATE TABLE IF NOT EXISTS users (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) NOT NULL DEFAULT 'analyst',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_users_email (email),
    INDEX idx_users_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Monitoring Logs Table
CREATE TABLE IF NOT EXISTS monitoring_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NULL,
    file_name VARCHAR(255) NOT NULL,
    file_path VARCHAR(1024) NOT NULL,
    event_type VARCHAR(50) NOT NULL,
    file_size BIGINT NOT NULL DEFAULT 0,
    risk_score INT NOT NULL DEFAULT 0,
    layer VARCHAR(50) NOT NULL DEFAULT 'layer2',
    status VARCHAR(50) NOT NULL DEFAULT 'processed',
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_logs_user_id (user_id),
    INDEX idx_logs_event_type (event_type),
    INDEX idx_logs_timestamp (timestamp),
    CONSTRAINT fk_logs_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Predictions Table
CREATE TABLE IF NOT EXISTS predictions (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    monitoring_log_id BIGINT NULL,
    prediction VARCHAR(50) NOT NULL DEFAULT 'SAFE',
    confidence FLOAT NOT NULL DEFAULT 0.0,
    risk_score INT NOT NULL DEFAULT 0,
    model_name VARCHAR(100) NOT NULL DEFAULT 'DEMO-MODEL',
    model_version VARCHAR(50) NOT NULL DEFAULT 'demo-v1',
    evidence_json JSON NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_predictions_log_id (monitoring_log_id),
    INDEX idx_predictions_prediction (prediction),
    INDEX idx_predictions_timestamp (timestamp),
    CONSTRAINT fk_predictions_log FOREIGN KEY (monitoring_log_id) REFERENCES monitoring_logs(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Alerts Table (merged from migrate_layer5.sql)
CREATE TABLE IF NOT EXISTS alerts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    alert_id VARCHAR(64) NOT NULL UNIQUE,
    prediction_id BIGINT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'INFO',
    risk_level VARCHAR(32) NOT NULL DEFAULT 'LOW',
    risk_score INT NOT NULL DEFAULT 0,
    decision VARCHAR(64) NOT NULL DEFAULT 'NO_RANSOMWARE_DECISION',
    title VARCHAR(255) NOT NULL,
    message TEXT NOT NULL,
    recommended_action VARCHAR(100) NOT NULL DEFAULT 'RECORD',
    response_json JSON NULL,
    reasons_json JSON NULL,
    acknowledged BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_alerts_prediction_id (prediction_id),
    INDEX idx_alerts_severity (severity),
    INDEX idx_alerts_risk_level (risk_level),
    INDEX idx_alerts_created_at (created_at),
    CONSTRAINT fk_alerts_prediction FOREIGN KEY (prediction_id) REFERENCES predictions(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Reports Table
CREATE TABLE IF NOT EXISTS reports (
    id VARCHAR(64) PRIMARY KEY,
    user_id BIGINT NULL,
    prediction_id BIGINT NULL,
    title VARCHAR(255) NOT NULL,
    directory VARCHAR(1024) NULL,
    tone VARCHAR(50) NOT NULL DEFAULT 'low',
    event_count INT NOT NULL DEFAULT 0,
    confidence FLOAT NOT NULL DEFAULT 0.0,
    status VARCHAR(50) NOT NULL DEFAULT 'PASSED',
    report_data JSON NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_reports_user_id (user_id),
    INDEX idx_reports_prediction_id (prediction_id),
    INDEX idx_reports_created_at (created_at),
    CONSTRAINT fk_reports_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT fk_reports_prediction FOREIGN KEY (prediction_id) REFERENCES predictions(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


-- 6. Incidents Table (Stage 6)
CREATE TABLE IF NOT EXISTS incidents (
    id VARCHAR(64) PRIMARY KEY,
    prediction_id BIGINT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'OPEN',
    severity VARCHAR(50) NOT NULL DEFAULT 'medium',
    confidence FLOAT NOT NULL DEFAULT 0.0,
    ticket_data JSON NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_incidents_status (status),
    INDEX idx_incidents_severity (severity),
    INDEX idx_incidents_prediction_id (prediction_id),
    CONSTRAINT fk_incidents_prediction FOREIGN KEY (prediction_id) REFERENCES predictions(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


-- 6. Runbook Executions Table (Phase A / Stage 4)
CREATE TABLE IF NOT EXISTS runbook_executions (
    id VARCHAR(64) PRIMARY KEY,
    incident_id VARCHAR(64) NULL,
    runbook_id VARCHAR(128) NOT NULL,
    runbook_version VARCHAR(32) NOT NULL DEFAULT '1.0.0',
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    selection_reason TEXT NULL,
    selected_at VARCHAR(64) NOT NULL,
    execution_data JSON NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_rb_exec_incident (incident_id),
    INDEX idx_rb_exec_status (status),
    CONSTRAINT fk_rb_exec_incident FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Runbook Step Executions Table (Phase A / Stage 4)
CREATE TABLE IF NOT EXISTS runbook_step_executions (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    execution_id VARCHAR(64) NOT NULL,
    step_id VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    attempts INT NOT NULL DEFAULT 0,
    started_at VARCHAR(64) NULL,
    completed_at VARCHAR(64) NULL,
    output_json JSON NULL,
    error TEXT NULL,
    UNIQUE KEY uq_exec_step (execution_id, step_id),
    CONSTRAINT fk_rb_step_exec FOREIGN KEY (execution_id) REFERENCES runbook_executions(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. Response Actions Table (Phase A / Stage 5)
CREATE TABLE IF NOT EXISTS response_actions (
    id VARCHAR(64) PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL,
    action_type VARCHAR(64) NOT NULL,
    target VARCHAR(255) NOT NULL,
    reason TEXT NULL,
    dry_run TINYINT(1) NOT NULL DEFAULT 1,
    approval_status VARCHAR(32) NOT NULL DEFAULT 'PENDING_APPROVAL',
    execution_status VARCHAR(32) NOT NULL DEFAULT 'NOT_STARTED',
    execution_result JSON NULL,
    created_at VARCHAR(64) NOT NULL,
    executed_at VARCHAR(64) NULL,
    UNIQUE KEY uq_incident_action_target (incident_id, action_type, target),
    INDEX idx_resp_incident (incident_id),
    INDEX idx_resp_approval (approval_status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9. Approval Requests Table (Phase A / Stage 5)
CREATE TABLE IF NOT EXISTS approval_requests (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    action_id VARCHAR(64) NOT NULL,
    incident_id VARCHAR(64) NOT NULL,
    decision VARCHAR(32) NOT NULL,
    approver VARCHAR(128) NOT NULL,
    comment TEXT NULL,
    decided_at VARCHAR(64) NOT NULL,
    UNIQUE KEY uq_approval_action (action_id),
    CONSTRAINT fk_approval_action FOREIGN KEY (action_id) REFERENCES response_actions(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 10. SOAR Audit Events Table (Phase A)
CREATE TABLE IF NOT EXISTS soar_audit_events (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    entity_type VARCHAR(32) NOT NULL,
    entity_id VARCHAR(64) NOT NULL,
    event_name VARCHAR(64) NOT NULL,
    payload_json JSON NULL,
    created_at VARCHAR(64) NOT NULL,
    INDEX idx_soar_audit_entity (entity_type, entity_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 11. SOAR Outbox Table (Phase B / T1.3)
CREATE TABLE IF NOT EXISTS soar_outbox (
    job_id VARCHAR(64) PRIMARY KEY,
    fingerprint VARCHAR(128) NOT NULL,
    incident_id VARCHAR(64) NULL,
    payload_json JSON NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    attempts INT NOT NULL DEFAULT 0,
    next_retry_at VARCHAR(64) NULL,
    last_error TEXT NULL,
    created_at VARCHAR(64) NOT NULL,
    updated_at VARCHAR(64) NOT NULL,
    INDEX idx_outbox_fingerprint (fingerprint),
    INDEX idx_outbox_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
