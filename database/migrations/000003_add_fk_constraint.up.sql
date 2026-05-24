-- Add foreign key constraint from vulnerabilities to vulnerability_reports
ALTER TABLE vulnerabilities
ADD CONSTRAINT fk_vulnerabilities_report
FOREIGN KEY (report_name) 
REFERENCES vulnerability_reports(report_name) 
ON DELETE CASCADE
ON UPDATE CASCADE;

-- Add index on report_name for better JOIN performance (if not exists)
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_report_name 
ON vulnerabilities(report_name);
