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

-- 4. Reports Table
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
