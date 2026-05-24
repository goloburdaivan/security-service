package services

import (
	"context"
	"fmt"
	"security-service/internal/core/domain"
	"security-service/internal/core/ports"
)

const (
	defaultPageSize = 50
	maxPageSize     = 100
)

type ReportService struct {
	reader     ports.ReportReader
	vulnReader ports.VulnerabilityReader
}

func NewReportService(reader ports.ReportReader, vulnReader ports.VulnerabilityReader) *ReportService {
	return &ReportService{reader: reader, vulnReader: vulnReader}
}

func (s *ReportService) ListReports(ctx context.Context, filter domain.ReportFilter, pageSize int, pageToken string) ([]domain.VulnerabilityReport, string, error) {
	pageSize = clampPageSize(pageSize)

	reports, nextToken, err := s.reader.ListReports(ctx, filter, pageSize, pageToken)
	if err != nil {
		return nil, "", fmt.Errorf("list reports: %w", err)
	}

	return reports, nextToken, nil
}

func (s *ReportService) GetReport(ctx context.Context, reportName string) (*domain.VulnerabilityReport, error) {
	report, err := s.reader.GetReport(ctx, reportName)
	if err != nil {
		return nil, fmt.Errorf("get report: %w", err)
	}

	return report, nil
}

func (s *ReportService) ListVulnerabilities(ctx context.Context, filter domain.VulnerabilityFilter, pageSize int, pageToken string) ([]domain.Vulnerability, string, error) {
	pageSize = clampPageSize(pageSize)

	vulns, nextToken, err := s.vulnReader.ListVulnerabilities(ctx, filter, pageSize, pageToken)
	if err != nil {
		return nil, "", fmt.Errorf("list vulnerabilities: %w", err)
	}

	return vulns, nextToken, nil
}

func clampPageSize(size int) int {
	if size <= 0 {
		return defaultPageSize
	}
	if size > maxPageSize {
		return maxPageSize
	}
	return size
}
