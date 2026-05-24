DROP INDEX IF EXISTS idx_reports_critical;
DROP INDEX IF EXISTS idx_reports_workload;
DROP TABLE IF EXISTS vulnerability_reports;

DROP INDEX IF EXISTS idx_last_seen;
DROP INDEX IF EXISTS idx_vulnerability_id;
DROP INDEX IF EXISTS idx_image;
DROP INDEX IF EXISTS idx_workload;
DROP INDEX IF EXISTS idx_severity_unresolved;
DROP INDEX IF EXISTS idx_unique_vuln;
DROP TABLE IF EXISTS vulnerabilities;
