-- Remove last_notified_at from vulnerability_reports
DROP INDEX IF EXISTS idx_vulnerability_reports_last_notified;

ALTER TABLE vulnerability_reports 
DROP COLUMN IF EXISTS last_notified_at;
