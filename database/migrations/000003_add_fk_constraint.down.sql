-- Remove foreign key constraint
ALTER TABLE vulnerabilities
DROP CONSTRAINT IF EXISTS fk_vulnerabilities_report;

-- Note: we keep the index as it's still useful for queries
-- DROP INDEX IF EXISTS idx_vulnerabilities_report_name;
