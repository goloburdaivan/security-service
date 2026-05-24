package repository

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	sq "github.com/Masterminds/squirrel"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"security-service/internal/core/domain"
)

var psql = sq.StatementBuilder.PlaceholderFormat(sq.Dollar)

var reportColumns = []string{
	"id::text", "report_name", "namespace", "workload_kind", "workload_name",
	"container_name", "image_name", "critical_count", "high_count",
	"medium_count", "low_count", "last_scan_at", "created_at", "updated_at",
}

type ReportReaderRepo struct {
	pool *pgxpool.Pool
}

func NewReportReader(pool *pgxpool.Pool) *ReportReaderRepo {
	return &ReportReaderRepo{pool: pool}
}

func (r *ReportReaderRepo) ListReports(ctx context.Context, filter domain.ReportFilter, pageSize int, pageToken string) ([]domain.VulnerabilityReport, string, error) {
	qb := psql.Select(reportColumns...).From("vulnerability_reports")

	if filter.Namespace != "" {
		qb = qb.Where(sq.Eq{"namespace": filter.Namespace})
	}
	if filter.WorkloadKind != "" {
		qb = qb.Where(sq.Eq{"workload_kind": filter.WorkloadKind})
	}
	if filter.WorkloadName != "" {
		qb = qb.Where(sq.Eq{"workload_name": filter.WorkloadName})
	}

	if pageToken != "" {
		cursor, err := decodeCursor(pageToken)
		if err != nil {
			return nil, "", fmt.Errorf("invalid page_token: %w", err)
		}
		qb = qb.Where(
			sq.Or{
				sq.Lt{"created_at": cursor.CreatedAt},
				sq.And{
					sq.Eq{"created_at": cursor.CreatedAt},
					sq.Lt{"report_name": cursor.ID},
				},
			},
		)
	}

	qb = qb.OrderBy("created_at DESC", "report_name DESC").
		Limit(uint64(pageSize + 1))

	query, args, err := qb.ToSql()
	if err != nil {
		return nil, "", fmt.Errorf("failed to build query: %w", err)
	}

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, "", fmt.Errorf("failed to query reports: %w", err)
	}
	defer rows.Close()

	reports, err := scanReports(rows)
	if err != nil {
		return nil, "", err
	}

	var nextPageToken string
	if len(reports) > pageSize {
		reports = reports[:pageSize]
		last := reports[pageSize-1]
		nextPageToken = encodeCursor(pageCursor{
			CreatedAt: last.CreatedAt,
			ID:        last.ReportName,
		})
	}

	return reports, nextPageToken, nil
}

func (r *ReportReaderRepo) GetReport(ctx context.Context, reportName string) (*domain.VulnerabilityReport, error) {
	query, args, err := psql.
		Select(reportColumns...).
		From("vulnerability_reports").
		Where(sq.Eq{"report_name": reportName}).
		ToSql()
	if err != nil {
		return nil, fmt.Errorf("failed to build query: %w", err)
	}

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query report: %w", err)
	}
	defer rows.Close()

	report, err := pgx.CollectOneRow(rows, pgx.RowToStructByPos[reportRow])
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get report: %w", err)
	}

	result := report.toDomain()
	return &result, nil
}

type reportRow struct {
	ID            string
	ReportName    string
	Namespace     string
	WorkloadKind  *string
	WorkloadName  *string
	ContainerName *string
	ImageName     *string
	CriticalCount int
	HighCount     int
	MediumCount   int
	LowCount      int
	LastScanAt    time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func (r reportRow) toDomain() domain.VulnerabilityReport {
	return domain.VulnerabilityReport{
		ID:            r.ID,
		ReportName:    r.ReportName,
		Namespace:     r.Namespace,
		WorkloadKind:  derefStr(r.WorkloadKind),
		WorkloadName:  derefStr(r.WorkloadName),
		ContainerName: derefStr(r.ContainerName),
		ImageName:     derefStr(r.ImageName),
		CriticalCount: r.CriticalCount,
		HighCount:     r.HighCount,
		MediumCount:   r.MediumCount,
		LowCount:      r.LowCount,
		LastScanAt:    r.LastScanAt,
		CreatedAt:     r.CreatedAt,
		UpdatedAt:     r.UpdatedAt,
	}
}

func scanReports(rows pgx.Rows) ([]domain.VulnerabilityReport, error) {
	dbRows, err := pgx.CollectRows(rows, pgx.RowToStructByPos[reportRow])
	if err != nil {
		return nil, fmt.Errorf("failed to scan reports: %w", err)
	}

	reports := make([]domain.VulnerabilityReport, 0, len(dbRows))
	for _, r := range dbRows {
		reports = append(reports, r.toDomain())
	}
	return reports, nil
}

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

type pageCursor struct {
	CreatedAt time.Time `json:"c"`
	ID        string    `json:"id"`
}

func encodeCursor(cursor pageCursor) string {
	data, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeCursor(token string) (pageCursor, error) {
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return pageCursor{}, fmt.Errorf("failed to decode token: %w", err)
	}

	var cursor pageCursor
	if err := json.Unmarshal(data, &cursor); err != nil {
		return pageCursor{}, fmt.Errorf("failed to unmarshal cursor: %w", err)
	}

	return cursor, nil
}
