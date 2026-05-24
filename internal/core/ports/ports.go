package ports

import (
	"context"
	"security-service/internal/core/domain"
)

type VulnerabilityRepository interface {
	UpsertVulnerability(ctx context.Context, vuln domain.Vulnerability) (domain.Vulnerability, error)
	UpsertVulnerabilityReport(ctx context.Context, report domain.VulnerabilityReport) (domain.VulnerabilityReport, error)
	BulkUpsertVulnerabilities(ctx context.Context, vulns []domain.Vulnerability) error
	BulkUpsertReports(ctx context.Context, reports []domain.VulnerabilityReport) error
}

type ReportReader interface {
	ListReports(ctx context.Context, filter domain.ReportFilter, pageSize int, pageToken string) ([]domain.VulnerabilityReport, string, error)
	GetReport(ctx context.Context, reportName string) (*domain.VulnerabilityReport, error)
}

type VulnerabilityReader interface {
	ListVulnerabilities(ctx context.Context, filter domain.VulnerabilityFilter, pageSize int, pageToken string) ([]domain.Vulnerability, string, error)
}

type NotificationPublisher interface {
	PublishSecurityEvent(ctx context.Context, event domain.TrivyEvent) error
}

type TrivyObserver interface {
	Start(ctx context.Context) error
	Stop()
}
