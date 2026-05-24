-- name: UpsertVulnerability :one
INSERT INTO vulnerabilities (
    report_name,
    namespace,
    workload_kind,
    workload_name,
    container_name,
    image_name,
    vulnerability_id,
    severity,
    pkg_name,
    installed_version,
    fixed_version,
    title,
    first_detected_at,
    last_seen_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW(), NOW()
)
ON CONFLICT (report_name, vulnerability_id) 
WHERE resolved_at IS NULL
DO UPDATE SET
    last_seen_at = NOW(),
    updated_at = NOW()
RETURNING *;

-- name: UpsertVulnerabilityReport :one
INSERT INTO vulnerability_reports (
    report_name,
    namespace,
    workload_kind,
    workload_name,
    container_name,
    image_name,
    critical_count,
    high_count,
    medium_count,
    low_count,
    last_scan_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW()
)
ON CONFLICT (report_name)
DO UPDATE SET
    critical_count = EXCLUDED.critical_count,
    high_count = EXCLUDED.high_count,
    medium_count = EXCLUDED.medium_count,
    low_count = EXCLUDED.low_count,
    last_scan_at = NOW(),
    updated_at = NOW()
RETURNING *;

-- name: GetReportByName :one
SELECT * FROM vulnerability_reports
WHERE report_name = $1;

-- name: UpdateReportNotificationTime :exec
UPDATE vulnerability_reports
SET last_notified_at = NOW()
WHERE report_name = $1;
