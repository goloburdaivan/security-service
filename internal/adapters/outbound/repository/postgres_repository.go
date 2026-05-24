package repository

import (
	"context"
	"fmt"
	"security-service/internal/adapters/outbound/db"
	"security-service/internal/core/domain"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresRepository struct {
	pool    *pgxpool.Pool
	queries *db.Queries
}

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{
		pool:    pool,
		queries: db.New(pool),
	}
}

func (r *PostgresRepository) UpsertVulnerability(ctx context.Context, vuln domain.Vulnerability) (domain.Vulnerability, error) {
	params := db.UpsertVulnerabilityParams{
		ReportName:       vuln.ReportName,
		Namespace:        vuln.Namespace,
		WorkloadKind:     pgtype.Text{String: vuln.WorkloadKind, Valid: vuln.WorkloadKind != ""},
		WorkloadName:     pgtype.Text{String: vuln.WorkloadName, Valid: vuln.WorkloadName != ""},
		ContainerName:    pgtype.Text{String: vuln.ContainerName, Valid: vuln.ContainerName != ""},
		ImageName:        pgtype.Text{String: vuln.ImageName, Valid: vuln.ImageName != ""},
		VulnerabilityID:  vuln.VulnerabilityID,
		Severity:         vuln.Severity,
		PkgName:          pgtype.Text{String: vuln.PkgName, Valid: vuln.PkgName != ""},
		InstalledVersion: pgtype.Text{String: vuln.InstalledVersion, Valid: vuln.InstalledVersion != ""},
		FixedVersion:     pgtype.Text{String: vuln.FixedVersion, Valid: vuln.FixedVersion != ""},
		Title:            pgtype.Text{String: vuln.Title, Valid: vuln.Title != ""},
	}

	result, err := r.queries.UpsertVulnerability(ctx, params)
	if err != nil {
		return domain.Vulnerability{}, fmt.Errorf("failed to upsert vulnerability: %w", err)
	}

	return domain.Vulnerability{
		ReportName:       result.ReportName,
		Namespace:        result.Namespace,
		WorkloadKind:     result.WorkloadKind.String,
		WorkloadName:     result.WorkloadName.String,
		ContainerName:    result.ContainerName.String,
		ImageName:        result.ImageName.String,
		VulnerabilityID:  result.VulnerabilityID,
		Severity:         result.Severity,
		PkgName:          result.PkgName.String,
		InstalledVersion: result.InstalledVersion.String,
		FixedVersion:     result.FixedVersion.String,
		Title:            result.Title.String,
	}, nil
}

func (r *PostgresRepository) UpsertVulnerabilityReport(ctx context.Context, report domain.VulnerabilityReport) (domain.VulnerabilityReport, error) {
	params := db.UpsertVulnerabilityReportParams{
		ReportName:    report.ReportName,
		Namespace:     report.Namespace,
		WorkloadKind:  pgtype.Text{String: report.WorkloadKind, Valid: report.WorkloadKind != ""},
		WorkloadName:  pgtype.Text{String: report.WorkloadName, Valid: report.WorkloadName != ""},
		ContainerName: pgtype.Text{String: report.ContainerName, Valid: report.ContainerName != ""},
		ImageName:     pgtype.Text{String: report.ImageName, Valid: report.ImageName != ""},
		CriticalCount: int32(report.CriticalCount),
		HighCount:     int32(report.HighCount),
		MediumCount:   int32(report.MediumCount),
		LowCount:      int32(report.LowCount),
	}

	result, err := r.queries.UpsertVulnerabilityReport(ctx, params)
	if err != nil {
		return domain.VulnerabilityReport{}, fmt.Errorf("failed to upsert report: %w", err)
	}

	return domain.VulnerabilityReport{
		ReportName:    result.ReportName,
		Namespace:     result.Namespace,
		WorkloadKind:  result.WorkloadKind.String,
		WorkloadName:  result.WorkloadName.String,
		ContainerName: result.ContainerName.String,
		ImageName:     result.ImageName.String,
		CriticalCount: int(result.CriticalCount),
		HighCount:     int(result.HighCount),
		MediumCount:   int(result.MediumCount),
		LowCount:      int(result.LowCount),
	}, nil
}

// BulkUpsertVulnerabilities uses COPY FROM for efficient bulk insert
func (r *PostgresRepository) BulkUpsertVulnerabilities(ctx context.Context, vulns []domain.Vulnerability) error {
	if len(vulns) == 0 {
		return nil
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	// Create temporary table
	_, err = tx.Exec(ctx, `
		CREATE TEMP TABLE temp_vulnerabilities (
			report_name TEXT NOT NULL,
			namespace TEXT NOT NULL,
			workload_kind TEXT,
			workload_name TEXT,
			container_name TEXT,
			image_name TEXT,
			vulnerability_id TEXT NOT NULL,
			severity TEXT NOT NULL,
			pkg_name TEXT,
			installed_version TEXT,
			fixed_version TEXT,
			title TEXT
		) ON COMMIT DROP
	`)
	if err != nil {
		return fmt.Errorf("failed to create temp table: %w", err)
	}

	// Prepare rows for COPY
	rows := make([][]interface{}, 0, len(vulns))
	for _, v := range vulns {
		rows = append(rows, []interface{}{
			v.ReportName,
			v.Namespace,
			nullableString(v.WorkloadKind),
			nullableString(v.WorkloadName),
			nullableString(v.ContainerName),
			nullableString(v.ImageName),
			v.VulnerabilityID,
			v.Severity,
			nullableString(v.PkgName),
			nullableString(v.InstalledVersion),
			nullableString(v.FixedVersion),
			nullableString(v.Title),
		})
	}

	// COPY data into temp table
	_, err = tx.CopyFrom(
		ctx,
		pgx.Identifier{"temp_vulnerabilities"},
		[]string{
			"report_name", "namespace", "workload_kind", "workload_name",
			"container_name", "image_name", "vulnerability_id", "severity",
			"pkg_name", "installed_version", "fixed_version", "title",
		},
		pgx.CopyFromRows(rows),
	)
	if err != nil {
		return fmt.Errorf("failed to copy data: %w", err)
	}

	// Insert from temp table with upsert logic
	_, err = tx.Exec(ctx, `
		INSERT INTO vulnerabilities (
			report_name, namespace, workload_kind, workload_name,
			container_name, image_name, vulnerability_id, severity,
			pkg_name, installed_version, fixed_version, title,
			first_detected_at, last_seen_at
		)
		SELECT 
			report_name, namespace, workload_kind, workload_name,
			container_name, image_name, vulnerability_id, severity,
			pkg_name, installed_version, fixed_version, title,
			NOW(), NOW()
		FROM temp_vulnerabilities
		ON CONFLICT (report_name, vulnerability_id) 
		WHERE resolved_at IS NULL
		DO UPDATE SET
			last_seen_at = NOW(),
			updated_at = NOW()
	`)
	if err != nil {
		return fmt.Errorf("failed to upsert from temp table: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

// BulkUpsertReports uses COPY FROM for efficient bulk insert of reports
func (r *PostgresRepository) BulkUpsertReports(ctx context.Context, reports []domain.VulnerabilityReport) error {
	if len(reports) == 0 {
		return nil
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	// Create temporary table
	_, err = tx.Exec(ctx, `
		CREATE TEMP TABLE temp_reports (
			report_name TEXT NOT NULL,
			namespace TEXT NOT NULL,
			workload_kind TEXT,
			workload_name TEXT,
			container_name TEXT,
			image_name TEXT,
			critical_count INT NOT NULL,
			high_count INT NOT NULL,
			medium_count INT NOT NULL,
			low_count INT NOT NULL
		) ON COMMIT DROP
	`)
	if err != nil {
		return fmt.Errorf("failed to create temp table: %w", err)
	}

	// Prepare rows for COPY
	rows := make([][]interface{}, 0, len(reports))
	for _, r := range reports {
		rows = append(rows, []interface{}{
			r.ReportName,
			r.Namespace,
			nullableString(r.WorkloadKind),
			nullableString(r.WorkloadName),
			nullableString(r.ContainerName),
			nullableString(r.ImageName),
			r.CriticalCount,
			r.HighCount,
			r.MediumCount,
			r.LowCount,
		})
	}

	// COPY data into temp table
	_, err = tx.CopyFrom(
		ctx,
		pgx.Identifier{"temp_reports"},
		[]string{
			"report_name", "namespace", "workload_kind", "workload_name",
			"container_name", "image_name", "critical_count", "high_count",
			"medium_count", "low_count",
		},
		pgx.CopyFromRows(rows),
	)
	if err != nil {
		return fmt.Errorf("failed to copy data: %w", err)
	}

	// Insert from temp table with upsert logic
	_, err = tx.Exec(ctx, `
		INSERT INTO vulnerability_reports (
			report_name, namespace, workload_kind, workload_name,
			container_name, image_name, critical_count, high_count,
			medium_count, low_count, last_scan_at
		)
		SELECT 
			report_name, namespace, workload_kind, workload_name,
			container_name, image_name, critical_count, high_count,
			medium_count, low_count, NOW()
		FROM temp_reports
		ON CONFLICT (report_name)
		DO UPDATE SET
			critical_count = EXCLUDED.critical_count,
			high_count = EXCLUDED.high_count,
			medium_count = EXCLUDED.medium_count,
			low_count = EXCLUDED.low_count,
			last_scan_at = NOW(),
			updated_at = NOW()
	`)
	if err != nil {
		return fmt.Errorf("failed to upsert from temp table: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

func nullableString(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}
