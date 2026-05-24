-- Add last_notified_at to vulnerability_reports
ALTER TABLE vulnerability_reports 
ADD COLUMN last_notified_at TIMESTAMP;

CREATE INDEX idx_vulnerability_reports_last_notified 
ON vulnerability_reports(last_notified_at);
