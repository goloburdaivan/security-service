-- Create vulnerabilities table
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_name VARCHAR(255) NOT NULL,
    namespace VARCHAR(255) NOT NULL,
    workload_kind VARCHAR(100),
    workload_name VARCHAR(255),
    container_name VARCHAR(255),
    image_name VARCHAR(500),
    vulnerability_id VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    pkg_name VARCHAR(255),
    installed_version VARCHAR(100),
    fixed_version VARCHAR(100),
    title TEXT,
    first_detected_at TIMESTAMP NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMP NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);

-- Create unique constraint to prevent duplicate vulnerability entries
CREATE UNIQUE INDEX idx_unique_vuln ON vulnerabilities(report_name, vulnerability_id) 
WHERE resolved_at IS NULL;

-- Indexes for queries
CREATE INDEX idx_severity_unresolved ON vulnerabilities(severity) 
WHERE resolved_at IS NULL;

CREATE INDEX idx_workload ON vulnerabilities(namespace, workload_name);

CREATE INDEX idx_image ON vulnerabilities(image_name) 
WHERE resolved_at IS NULL;

CREATE INDEX idx_vulnerability_id ON vulnerabilities(vulnerability_id);

CREATE INDEX idx_last_seen ON vulnerabilities(last_seen_at DESC);

-- Create vulnerability_reports table for summary tracking
CREATE TABLE IF NOT EXISTS vulnerability_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_name VARCHAR(255) NOT NULL UNIQUE,
    namespace VARCHAR(255) NOT NULL,
    workload_kind VARCHAR(100),
    workload_name VARCHAR(255),
    container_name VARCHAR(255),
    image_name VARCHAR(500),
    critical_count INT NOT NULL DEFAULT 0,
    high_count INT NOT NULL DEFAULT 0,
    medium_count INT NOT NULL DEFAULT 0,
    low_count INT NOT NULL DEFAULT 0,
    last_scan_at TIMESTAMP NOT NULL DEFAULT NOW(),
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_reports_workload ON vulnerability_reports(namespace, workload_name);
CREATE INDEX idx_reports_critical ON vulnerability_reports(critical_count DESC);
